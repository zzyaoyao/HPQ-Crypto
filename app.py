"""HPQ-Crypto classroom dashboard. Bind to loopback only."""
from time import perf_counter_ns
from datetime import datetime
from hashlib import sha256
from html import escape
from pathlib import Path
import streamlit as st
from cryptography.exceptions import UnsupportedAlgorithm
from src.dashboard_ops import data, LABELS, SIZES, open_keys, process
from src.protocol_header import Suite, header_size
from src.recipient_keys import RecipientKeys
from src.envelope import EnvelopeError
from experiments.security_evaluation import evaluate
import pandas as pd

st.set_page_config(page_title="HPQ-Crypto · Research lab",page_icon="◈",layout="wide")
st.markdown("""<style>
.stApp {background:#f5f8fc;color:#112c49}
[data-testid="stHeader"]{background:transparent;height:2rem}
.block-container{max-width:1230px!important;padding:2.5rem 3.8% 4rem!important}
[data-testid="stSidebar"]{background:#0b213d; min-width:255px!important}
[data-testid="stSidebar"] [data-testid="stSidebarContent"]{padding-top:0}
[data-testid="stSidebar"] [data-testid="stSidebarUserContent"]{padding-top:1.3rem}
[data-testid="stSidebar"] button[kind="secondary"],[data-testid="stSidebar"] button[kind="primary"]{justify-content:flex-start!important;border:0;color:#d8e6f4;background:transparent;padding:.8rem 1rem}
[data-testid="stSidebar"] button[kind="primary"]{background:#164872;color:white;box-shadow:inset 3px 0 #53d5c0}
[data-testid="stSidebar"] button[kind="secondary"]:hover{background:#123354}
[data-testid="stSidebar"] hr{border-color:#29415c}
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p{color:#bad1e7}
[data-testid="stVerticalBlockBorderWrapper"],[data-testid="stVerticalBlock"][data-border="true"]{background:white}
h1,h2,h3{color:#0b2748!important;letter-spacing:-.025em}
h1{font-size:2.05rem!important;padding:0 0 .3rem!important}
h3{font-size:1.13rem!important}
.stButton button[kind="primary"]{background:#115cb4;border-color:#115cb4}
.kicker{font:700 11px monospace;letter-spacing:1.7px;color:#19726b;margin-bottom:7px}
.brand{color:white;font-weight:750;font-size:24px;letter-spacing:-.8px;margin:12px 0 4px}
.brand b{color:#60ddc7;margin-right:6px}
.side{color:#9ebbd6;font-size:13px;line-height:1.65}
.hero{background:linear-gradient(112deg,#0b284c,#124774);color:white;padding:28px 30px;border-radius:16px;position:relative;overflow:hidden}
.hero strong{font-size:clamp(23px,2.3vw,34px);line-height:1.25;letter-spacing:-.8px;display:block;margin:12px 0}
.hero .copy{color:#d0e1f3;font-size:15px;max-width:64%}
.hero svg{position:absolute;right:2%;width:30%;height:90%;top:5%}
.hero{margin-bottom:16px}
.stat{margin-bottom:16px;background:white;border:1px solid #dde6ef;border-radius:12px;padding:15px 18px;}
.stat b{display:block;font-size:26px;letter-spacing:-.8px;color:#102f54}
.stat span{color:#526883;font-size:13px}
.track{height:12px;border-radius:3px;background:#e7eef7}
.barrow{display:grid;grid-template-columns:105px 1fr 100px;align-items:center;gap:12px;font-size:14px;margin:15px 0;font-variant-numeric:tabular-nums}
@media(max-width:700px){.hero svg{display:none}.hero .copy{max-width:100%}.barrow{grid-template-columns:85px 1fr 85px}}
[data-testid="stSidebar"] [data-baseweb="select"] *{color:white!important;fill:white!important}
[data-testid="stSidebar"] [data-baseweb="select"]>div{background:#193b60!important}
[data-testid="stSidebar"] [data-testid="stSidebarCollapseButton"] *{color:white!important}
[data-testid="stSidebar"] button p{font-size:14px}
[data-testid="stSidebar"] hr{margin:5px 0}
[data-testid="stAppDeployButton"]{display:none}
.block-container{padding-top:1.8rem!important}
[data-testid="stSidebar"] [data-testid="stVerticalBlock"]{gap:.45rem}
[data-testid="stSidebar"] button[kind]{min-height:40px;padding:.5rem .85rem}
.stat{padding:12px 16px;margin-bottom:8px}
.stat b{font-size:24px}
.strip{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;border-radius:9px;background:#e2edf8;color:#174777;flex-wrap:wrap;font-size:14px;margin-bottom:8px}
.strip.live{color:#05685c;background:#d9f4ed}
.pieces{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:6px 0 12px}
.piece{border-top:4px solid;padding:8px 11px;background:white;border-radius:5px;font-size:13px}
.piece b{display:block;font-size:16px}
.hashrow{display:flex;flex-wrap:wrap;gap:10px;align-items:center;font-size:13px;margin:5px 0}
.hashrow span{min-width:90px;color:#536a82}
.hashrow code{font-size:13px;overflow-wrap:anywhere;white-space:normal;color:#173755}
@media(max-width:680px){.pieces{grid-template-columns:repeat(2,1fr)}}
</style>""",unsafe_allow_html=True)
ss=st.session_state
pages=["Overview","Key Management","File Encryption","Security Evaluation","Performance Dashboard"]
icons=["dashboard","key","lock","verified_user","monitoring"]
ss.setdefault("page",0)
ss.setdefault("ring",{})
ss.setdefault("epoch",0)


def clear_file():
    ss.pop("output",None)
    ss.epoch+=1


def navigate(i):
    ss.page=i
    clear_file()


def forget():
    ss.ring={}
    clear_file()


def html(code):
    st.markdown(code,unsafe_allow_html=True)


def stats(values):
    for col,(label,value,note) in zip(st.columns(len(values)),values):
        with col:
            html(f'<div class="stat"><span>{label}</span><b>{value}</b><span>{note}</span></div>')


def bars(items, unit, decimals=2, highlight=None):
    peak=max(items.values()) or 1
    text=""
    for label,v in items.items():
        color="#078779" if label==(highlight or LABELS[suite]) else "#4478b7"
        text+=f'<div class="barrow"><span>{escape(label)}</span><div class="track"><div style="height:100%;background:{color};border-radius:3px;width:{100*v/peak:.4f}%"></div></div><b style="text-align:right">{v:,.{decimals}f} {unit}</b></div>'
    html(text)


summary,history,meta=data()
with st.sidebar:
    html('<div class="brand"><b>◈</b> HPQ-Crypto</div><div class="side">Applied cryptography lab</div>')
    st.divider()
    for i,page in enumerate(pages):
        st.button(page,icon=f":material/{icons[i]}:",type="primary" if i==ss.page else "secondary",
                  width="stretch",on_click=navigate,args=(i,))
    st.divider()
    choice=st.selectbox("Active suite",list(LABELS.values()),index=2,on_change=clear_file)
    suite=next(s for s in Suite if LABELS[s]==choice)
    keys=ss.ring.get(suite)
    html('<div class="side">'+("● Recipient loaded" if keys else "○ No recipient loaded")+'<br>Local research prototype · v1</div>')
    st.button("Clear session keys",on_click=forget,icon=":material/delete_outline:")
html(f'<div class="kicker">HPQ   /   RESEARCH WORKSPACE     &nbsp; 0{ss.page+1} — 05</div>')
st.title(pages[ss.page])
extra=header_size(suite)+28
if ss.page==0:
    html("""<div class="hero"><div class="kicker" style="color:#70dfc6">HYBRID POST-QUANTUM ENCRYPTION</div>
<strong>Two shared secrets.<br>One file key.</strong>
<div class="copy">Compare X25519 and ML-KEM, derive a file key with HKDF-SHA256 and protect the payload with AES-256-GCM.</div>
<svg viewBox="0 0 280 200" aria-hidden="true"><g fill="none" stroke="#4bcab9" stroke-width="1.4">
<path d="M135 16 220 48V98Q215 151 135 186Q55 151 50 98V48Z" fill="#14395c"/>
<path d="M135 30 206 57V98Q201 142 135 170Q69 142 64 98V57Z" stroke-dasharray="3 5"/>
<path d="M117 94V79a18 18 0 0 1 36 0V94" stroke-width="6" stroke="#d9f8ff"/>
<rect x="104" y="91" width="62" height="44" rx="8" fill="#70dfc6"/><path d="M135 109v10" stroke="#12375b" stroke-width="6" stroke-linecap="round"/>
<path d="M5 72H36L63 99H104M270 72H234L207 99H166M14 129H44L62 111H104M256 129H226L208 111H166"/>
<g fill="#70dfc6"><circle cx="5" cy="72" r="4"/><circle cx="270" cy="72" r="4"/><circle cx="14" cy="129" r="4"/><circle cx="256" cy="129" r="4"/></g></g></svg></div>""".replace("\n",""))
    stats([("Suites","5","Three modes · two extensions"),("Security cases",f"{(history.verdict=='PASS').sum()}/80","Recorded Phase 4 checks"),("Timing records",f"{meta['rows']:,}","Full benchmark · 74 groups")])
    a,b=st.columns([1.4,1])
    with a:
        with st.container(border=True):
            st.subheader("Envelope overhead")
            st.caption("Extra bytes per file · teal marks the selected suite")
            bars({n:header_size(s)+28 for s,n in LABELS.items()},"B",0)
    with b:
        with st.container(border=True):
            st.subheader("Try a round trip")
            st.write("1. Generate a temporary recipient key.\n\n2. Encrypt a sample or upload a file.\n\n3. Recover it and compare SHA-256.")
            st.button("Open key management",type="primary",on_click=navigate,args=(1,))
            st.caption("Use test files only. This prototype does not authenticate senders.")
elif ss.page==1:
    st.caption("One active recipient per suite. Verify the fingerprint through a separate trusted channel.")
    action=st.radio("Key source",["Temporary","Create on disk","Load from disk"],horizontal=True)
    if action=="Temporary":
        st.info("Temporary keys are lost on refresh, replacement or session reset. Use disk keys to reopen files later.")
        if st.button("Generate temporary keys",type="primary",disabled=keys is not None):
            ss.ring[suite]=RecipientKeys.generate(suite)
            clear_file()
            st.rerun()
    else:
        new=action=="Create on disk"
        st.caption("Local folder under secrets/ · CLI-compatible encrypted PKCS#8 components. Existing folders are never replaced.")
        with st.form("local-"+action,clear_on_submit=True):
            name=st.text_input("Key folder name",placeholder="bob")
            pin="" if new else st.text_input("Trusted fingerprint · 64 hex characters")
            pw=st.text_input("Key password",type="password")
            again=st.text_input("Confirm password",type="password") if new else pw
            submit=st.form_submit_button("Create keys" if new else "Load keys",type="primary")
        if submit:
            try:
                if pw!=again or not pw or (new and len(pw)<12):
                    st.error("Enter matching passwords. New passwords must be at least 12 characters.")
                else:
                    ss.ring[suite]=open_keys(name,suite,pw,pin,new)
                    clear_file()
                    st.rerun()
            except FileExistsError:
                st.error("Folder already exists. Choose another name.")
            except (OSError,ValueError,TypeError,UnsupportedAlgorithm):
                st.error("Key operation failed. Check the folder, password, suite and trusted fingerprint.")
    if keys:
        p=keys.public_bundle()
        st.subheader(choice+" · active public fingerprint")
        st.code(p.key_id.hex(),language=None)
        st.caption("Save the fingerprint separately. Never distribute part0.key or part1.key.")
        st.download_button("Download public bundle",p.to_bytes(),"recipient.pub")
        st.button("Open file encryption",type="primary",on_click=navigate,args=(2,))
    elif action=="Temporary":
        st.caption("If a suite already has a key, clear session keys before replacing it.")
elif ss.page==2:
    st.caption("Local processing · Test files only · 64 MiB maximum plaintext")
    method={"Classical":"X25519","PQ768":"ML-KEM-768","PQ1024":"ML-KEM-1024",
            "Hybrid768":"X25519 + ML-KEM-768","Hybrid1024":"X25519 + ML-KEM-1024"}[choice]
    html(f'<div class="strip"><b>{method}</b><span>HKDF-SHA256</span><span>AES-256-GCM</span><b>{extra:,} B overhead</b></div>')
    mode=st.radio("Operation",["Encrypt","Decrypt","Round trip"],horizontal=True,on_change=clear_file)
    dec=mode=="Decrypt"
    external=mode=="Encrypt" and st.checkbox("Use an external recipient public bundle",on_change=clear_file)
    if not external and not keys:
        st.info("Load or generate a recipient for "+choice+" first.")
        st.button("Open key management",type="primary",on_click=navigate,args=(1,))
        st.stop()
    def invalidate():
        ss.pop("output",None)
    if external:
        pub=st.file_uploader("Recipient .pub",type="pub",max_upload_size=1,on_change=invalidate)
        pin=st.text_input("Independently trusted fingerprint",on_change=invalidate)
    else:
        st.caption(f"Active recipient · {keys.public_bundle().key_id.hex()[:16]}…")
    sample=not dec and st.checkbox("Use a built-in 1 KiB sample",on_change=clear_file)
    file=None if sample else st.file_uploader("Encrypted .hpq" if dec else "Choose a file",
                      type="hpq" if dec else None,max_upload_size=65 if dec else 64,
                      key=f"file{ss.epoch}",on_change=invalidate)
    ready=(sample or file is not None) and (not external or (pub is not None and bool(pin)))
    if st.button(mode+" file",type="primary",disabled=not ready):
        invalidate()
        raw=bytes(range(256))*4 if sample else file.getvalue()
        name="sample.bin" if sample else Path(file.name).name
        try:
            start=perf_counter_ns()
            out=process(raw,suite,keys,dec,pub.getvalue() if external else None,pin if external else "")
            mid=perf_counter_ns()
            restored=process(out,suite,keys,True) if mode=="Round trip" else None
            end=perf_counter_ns()
            if restored is not None and restored!=raw:
                raise ValueError("Mismatch")
            ss.output=(name,len(raw),sha256(raw).hexdigest(),out,restored,(mid-start)/1e6,(end-mid)/1e6)
        except (ValueError,TypeError,UnsupportedAlgorithm):
            st.error("Operation rejected. Check size, suite, recipient, fingerprint and file integrity.")
    if "output" in ss:
        name,n,digest,out,restored,first,second=ss.output
        st.success("Recovered bytes match the original." if restored is not None else "Authenticated decryption complete." if dec else "File encrypted.")
        stats([("Input",f"{n:,} B","Source bytes"),("Output",f"{len(out):,} B","Plaintext" if dec else "HPQC envelope"),("Overhead",f"{extra:,} B",choice)])
        sizes=[("Header",header_size(suite),"#305f9e"),("Nonce",12,"#7486aa"),
               ("Ciphertext",len(out) if dec else n,"#058975"),("Tag",16,"#bc762f")]
        timing=("Decrypt" if dec else "Encrypt")+f" {first:.3f} ms"
        if restored is not None:
            timing+=f"   ·   Decrypt {second:.3f} ms"
        st.caption("Single run  ·  "+timing+"  ·  excludes upload and download")
        html('<div class="pieces">'+''.join(f'<div class="piece" style="border-color:{color}">{label}<b>{v:,} B</b></div>' for label,v,color in sizes)+'</div>')
        endhash=sha256(out if restored is None else restored).hexdigest()
        label="Recovered" if restored is not None or dec else "Package"
        badge='<b style="color:#06705e">MATCH</b>' if restored is not None and digest==endhash else ""
        html(f'<div class="hashrow"><span>Input SHA-256</span><code>{digest}</code></div><div class="hashrow"><span>{label} SHA-256</span><code>{endhash}</code>{badge}</div>')
        target=("restored_"+name.removesuffix(".hpq")) if dec else name+".hpq"
        actions=st.columns(3)
        actions[0].download_button("Download recovered file" if dec else "Download .hpq",out,target,mime="application/octet-stream")
        if restored is not None:
            actions[1].download_button("Download recovered file",restored,"restored_"+name,mime="application/octet-stream")
        actions[2].button("Clear file",on_click=clear_file)
elif ss.page==3:
    st.caption("Historical evidence and new checks are separate. Live checks use disposable keys and synthetic files.")
    view=st.radio("Evidence",["Recorded · Phase 4","Live checks"],horizontal=True)
    if view=="Live checks":
        if st.button("Run 16 checks · "+choice,type="primary"):
            from dataclasses import asdict
            ss["live"+choice]=pd.DataFrame([asdict(r) for r in evaluate(suite)])
            ss["when"+choice]=datetime.now().astimezone().strftime("%H:%M:%S %Z")
        frame=ss.get("live"+choice)
        if frame is None:
            st.info("Run checks for the active suite to view its results.")
            st.stop()
    else:
        frame=history if st.checkbox("Show all five suites",value=True) else history[history.suite==suite.name]
    if view=="Live checks":
        html(f'<div class="strip live"><b>LIVE CHECKS · {choice}</b><span>Last run {ss["when"+choice]}</span></div>')
    else:
        scope="All five suites" if len(frame)==80 else choice
        html(f'<div class="strip"><b>RECORDED · PHASE 4</b><span>{scope} · Saved results</span></div>')
    stats([("Passed",f"{(frame.verdict=='PASS').sum()}/{len(frame)}","Expected outcomes"),
           ("Restored",str((frame.output_state=="EXACT").sum()),"Exact bytes"),
           ("Rejected",str((frame.observed=='REJECTED').sum()),"Invalid input"),
           ("Preserved",str((frame.output_state=='PRESERVED').sum()),"Existing files")])
    st.dataframe(frame,hide_index=True,width="stretch",height=395,
                 column_config=dict(suite="Suite",case="Case",expected="Expected",observed="Observed",
                                    output_state="File state",verdict="Verdict"))
    st.download_button("Export checks",frame.to_csv(index=False),"checks.csv","text/csv")
    st.caption("Functional checks do not establish formal security, sender identity or replay protection.")
else:
    st.caption("Recorded run 76ff70fc · Windows · Python "+meta["python"]+" · 25,500 observations · no disk I/O")
    section=st.radio("Measurement",["Payload","Keys","ML-KEM parameters","Overhead"],horizontal=True)
    table=summary.copy()
    if section in ("Payload","Overhead"):
        controls=st.columns([2,1])
        size=controls[0].select_slider("Payload size",list(SIZES.values()),value="1 MiB")
        n=next(k for k,v in SIZES.items() if v==size)
        op=controls[1].radio("Operation",["encrypt","decrypt"],horizontal=True) if section=="Payload" else "encrypt"
        table=table[(table.input_bytes==n)&(table.operation==op)]
    elif section=="Keys":
        op=st.radio("Operation",["generate","sender","receiver"],horizontal=True)
        table=table[(table.group=="keys")&(table.operation==op)]
    else:
        op=st.radio("Operation",["keygen","encaps","decaps"],horizontal=True)
        table=table[(table.group=="E06")&(table.operation==op)]
        st.caption("pqcrypto backend · compare these parameters within this group only.")
    order=["512","768","1024"] if section=="ML-KEM parameters" else [s.name for s in Suite]
    table=table.set_index("mode").loc[order]
    table.index=[str(k) if k.isdigit() else LABELS[Suite[k]] for k in table.index]
    overhead=section=="Overhead"
    col="extra_bytes" if overhead else "median_us"
    if section=="Payload":
        m=table[col]
        delta=100*(m.Hybrid768/m.PQ768-1)
        stats([("PQ768",f"{m.PQ768/1000:.4f} ms","Median"),("Hybrid768",f"{m.Hybrid768/1000:.4f} ms","Median"),
               ("Hybrid vs PQ",f"{delta:+.2f}%","Ratio of medians")])
    if section=="Payload":
        left,right=st.columns([1.2,1])
        with right.container(border=True):
            st.subheader("Hybrid768 vs PQ768 · "+op)
            trend=summary[(summary.group=="payload") & (summary.operation==op)].pivot(index="input_bytes",columns="mode",values="median_us")
            delta_by_size=(trend.HYBRID768/trend.PQ768-1)*100
            values={SIZES[k]:v for k,v in delta_by_size.items()}
            bars(values,"%",2,highlight=size)
            st.caption("Median time increase · 30 rounds per size")
    else:
        left=st
    with left.container(border=True):
        st.subheader("Extra bytes per package" if overhead else "Median latency · "+op)
        if section=="Payload":
            bars((table[col]/1000).to_dict(),"ms",4)
            st.caption("Teal marks the active suite · in-memory operation")
        else:
            bars(table[col].to_dict(),"B" if overhead else "µs",0 if overhead else 2)
    subset=["extra_bytes","overhead_pct"] if overhead else ["count","median_us","mean_us","sd_us","p95_us"]
    st.table(table[subset].rename(columns={"count":"Trials","median_us":"Median (µs)","mean_us":"Mean (µs)","p95_us":"P95 (µs)","sd_us":"SD (µs)","extra_bytes":"Extra bytes","overhead_pct":"Overhead (%)"}).round(5))
    st.caption("Times in microseconds. Payload operations include key establishment. Small differences may reflect measurement variability.")
    st.download_button("Download full summary",summary.to_csv(index=False),"summary.csv","text/csv")
