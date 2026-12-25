"""Run with python compare_phase5.py phase5_full_76ff70fc.zip"""
import sys,zipfile
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from pathlib import Path
if len(sys.argv) == 1:
    r=pd.read_csv(Path(__file__).resolve().parents[1] / "results" / "reference" / "raw.csv")
else:
 with zipfile.ZipFile(sys.argv[1]) as archive:
    r=pd.read_csv(archive.open("raw.csv"))
rng=np.random.default_rng(20261225)
records=[]
for (size,op),t in r[r.group=='payload'].groupby(['input_bytes','operation']):
 w=t.pivot(index='trial',columns='mode',values='elapsed_ns').sort_index()
 ix=rng.integers(0,len(w),(10000,len(w)))
 h=w.HYBRID768.values
 for base in ['PQ768','CLASSICAL']:
  b=w[base].values
  d=(np.median(h[ix],axis=1)/np.median(b[ix],axis=1)-1)*100
  lo,hi=np.percentile(d,[2.5,97.5])
  records.append((size,op,base,np.median(b)/1000,np.median(h)/1000,(np.median(h)-np.median(b))/1000,(np.median(h)/np.median(b)-1)*100,lo,hi))
out=pd.DataFrame(records,columns=['bytes','operation','baseline','baseline_us','hybrid768_us','difference_us','increase_pct','lower_pct','upper_pct'])
print(out.round(2).to_string(index=False))
out.to_csv('HPQ-Phase5-Comparisons.csv',index=False,float_format='%.5f')
fig,axs=plt.subplots(1,2,figsize=(11,5))
fig.subplots_adjust(left=.10,right=.97,bottom=.22,top=.75,wspace=.25)
fig.text(.04,.90,'Hybrid768 latency relative to PQ768',fontsize=20,fontweight='bold',color='#142c43')
fig.text(.04,.82,'Difference between median times, as a percentage of the PQ768 median',fontsize=12)
for ax,sizes,title in zip(axs,[[1024,102400,1048576],[10485760,52428800]],['1 KiB to 1 MiB','10 to 50 MiB  /  expanded scale']):
 ax.axhline(0,c='#657483',lw=1)
 for j,(op,col) in enumerate([('encrypt','#007469'),('decrypt','#a84417')]):
  t=out[(out.baseline=='PQ768') & (out.operation==op) & out.bytes.isin(sizes)]
  x=np.arange(len(t))+(j-.5)*.35
  ax.errorbar(x,t.increase_pct,yerr=[t.increase_pct-t.lower_pct,t.upper_pct-t.increase_pct],fmt='o',capsize=5,color=col,label=op.title())
  for i,(_,v) in enumerate(t.iterrows()):
   ax.annotate(f'{v.increase_pct:.2f}%',(x[i],v.upper_pct),xytext=(0,9),textcoords='offset points',ha='center',fontsize=9,color=col)
 ax.set_xticks(range(len(sizes)),['1 KiB','100 KiB','1 MiB'] if len(sizes)==3 else ['10 MiB','50 MiB'])
 ax.set_xlim(-.5,len(sizes)-.5)
 ax.set_ylim((-4,100) if len(sizes)==3 else (-3,4))
 ax.set_title(title,loc='left',fontsize=12)
 ax.spines[['right','top','left']].set_visible(False)
 ax.grid(axis='y',alpha=.15)
 ax.yaxis.set_major_formatter('{x:g}%')
axs[0].legend(frameon=False)
fig.text(.04,.07,'Whiskers show 95% paired bootstrap intervals across 30 rounds per size (10,000 resamples). Disk I/O excluded.',fontsize=10)
fig.savefig('HPQ-Phase5-Latency.png',dpi=200)
