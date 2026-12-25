"""Phase 6 integration checks for the Streamlit application."""
from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest
from src import dashboard_ops as ops
from src.protocol_header import Suite, header_size
from src.recipient_keys import RecipientKeys
from src.envelope import EnvelopeError


@pytest.mark.parametrize("suite",list(Suite))
def test_external(suite):
    key=RecipientKeys.generate(suite)
    pub=key.public_bundle()
    msg=b"HPQC test"
    package=ops.process(msg,suite,None,False,pub.to_bytes(),pub.key_id.hex())
    assert len(package)==len(msg)+header_size(suite)+28
    assert ops.process(package,suite,key,True)==msg
    with pytest.raises(EnvelopeError):
        ops.process(package[:-1],suite,key,True)
    with pytest.raises(ValueError):
        ops.process(msg,suite,None,False,pub.to_bytes(),"00"*32)


@pytest.mark.parametrize("name",["..","../abc","CON","x/y",""])
def test_bad_path(name):
    with pytest.raises(ValueError):
        ops.directory(name)


def test_restore(tmp_path,monkeypatch):
    monkeypatch.setattr(ops,"ROOT",tmp_path)
    suite=Suite.HYBRID768
    password="disposable-test-only"
    k=ops.open_keys("example",suite,password,"",True)
    pub=k.public_bundle()
    assert ops.open_keys("example",suite,password,pub.key_id.hex(),False).public_bundle()==pub
    with pytest.raises(ValueError):
        ops.open_keys("example",suite,"wrong",pub.key_id.hex(),False)
    with pytest.raises(FileExistsError):
        ops.open_keys("example",suite,password,"",True)


def test_run_data():
    s,a,m=ops.data()
    assert s["count"].sum()==m["rows"]==25500
    assert a.verdict.eq("PASS").sum()==80
    assert s.query("mode=='HYBRID768' and input_bytes==1024 and operation=='encrypt'").median_us.item()==pytest.approx(102.7)


def test_navigation():
    app=AppTest.from_file(str(Path(__file__).resolve().parents[1]/"app.py"),default_timeout=20).run()
    def click(label):
        next(b for b in app.button if b.label==label).click().run()
        assert not app.exception
    click("Key Management")
    click("Generate temporary keys")
    click("Open file encryption")
    app.radio[0].set_value("Round trip").run()
    app.checkbox[0].check().run()
    click("Round trip file")
    assert app.success
    app.selectbox[0].select("PQ768").run()
    assert "output" not in app.session_state and not app.success
    app.selectbox[0].select("Hybrid768").run()
    click("Security Evaluation")
    app.radio[0].set_value("Live checks").run()
    click("Run 16 checks · Hybrid768")
    assert app.dataframe[0].value.verdict.eq("PASS").sum()==16
    click("Performance Dashboard")
    for label in ["Keys","ML-KEM parameters","Overhead","Payload"]:
        app.radio[0].set_value(label).run()
        assert not app.exception and app.table
    click("Clear session keys")
    assert not app.session_state["ring"]
