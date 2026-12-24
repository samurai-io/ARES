import React, {useEffect, useState} from "react";
import {createRoot} from "react-dom/client";

import {EvidenceRegister} from "./evidence";
import {requestJSON} from "./api";

type Agent = {id:string,name:string,group:string,tools:string[]};
type Schedule = {name:string,interval:string,enabled:boolean,due:string,last_run:string|null};
type Ticket = {id:number,state:string,report_id:number,reviewer:string|null,draft:{action:string,evidence:number[]}[]};
type State = {user:{name:string,role:string},counts:{kind:string,n:number}[],model:string,agents:Agent[],
    reports:{id:number,actor:string,created:string}[],schedules:Schedule[],tickets:Ticket[]};
type Review = {agent:string,tool:string,records:number,next_step:string,observations:string[],evidence:number[]};
type Report = {id:number,question:string,reviews:Review[],model?:{status:string,text?:string,sources:number[]}};
type Event = {id:number,ts:string,actor:string,event:string,info:Record<string,unknown>};
const pages = ["Dashboard","Evidence","Commander","Beacon","Scheduler","Reports","Services"];
const formatDate = (s:string|null) => s ? new Date(s).toLocaleString() : "Awaiting first run";
const defaultTask = "Review the last 24 hours of authentication logs.";
function App(){
    const [token,T]=useState(""), [secret,S]=useState(""), [page,P]=useState(pages[0]);
    const [state,U]=useState<State|null>(null), [err,E]=useState(""), [busy,B]=useState(false);
    const [question,Q]=useState(defaultTask), [role,R]=useState(""), [asset,A]=useState(""), [ai,AI]=useState(true);
    const [report,F]=useState<Report|null>(null), [activity,V]=useState<Event[]>([]);
    const [fmt,M]=useState("records"), [file,L]=useState<File|null>(null), [notice,N]=useState("");
    const [detail,D]=useState<string|null>(null), [closure,C]=useState("");
    const [kind, setKind] = useState("");
    const [services, setServices] = useState<{name:string,status:string,detail:string}[] | null>(null);
    useEffect(() => {
        if (!state || page !== "Services") return;
        let active = true;
        setServices(null);
        requestJSON("/api/services", token)
            .then(rows => {if (active) setServices(rows);})
            .catch(err => {if (active) E(err.message);});
        return () => {active = false;};
    }, [page, state, token]);
    const write=state && ["admin","analyst"].includes(state.user.role);
    async function api(path:string, method="GET", body?:BodyInit, credential=token, json=false){
        return requestJSON(path, credential, method, body, json);
    }
    async function act(action:()=>Promise<void>){
        B(true); E(""); N("");
        try{ await action(); }catch(ex){E(String(ex instanceof Error?ex.message:ex));}
        finally{B(false);}
    }
    const refresh=async()=>U(await api("/api/state"));
    useEffect(()=>{
        if(!state || page!=="Beacon")return;
        let live=true;
        const update=()=>api("/api/beacon").then(r=>{if(live)V(r);}).catch(e=>{if(live)E(e.message);});
        update(); const timer=setInterval(update,4000);return()=>{live=false;clearInterval(timer);};
    },[page,token,!!state]);
    function navigate(p:string){P(p);N("");E("");D(null);}
    async function openEvidence(id:number){
        const [record,graph]=await Promise.all([api("/api/evidence/"+id),api("/api/graph/"+id)]);
        D(JSON.stringify({record,related:graph.links},null,2));
    }
    function exportReport(r:Report){
        const url=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:"application/json"}));
        const a=document.createElement("a");a.href=url;a.download="ares-report-"+r.id+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    }
    if(!state)return <main className="signin"><div><div className="brand"><b>Λ</b> ARES</div><h1>Defense workspace</h1>
        <form onSubmit={e=>{e.preventDefault();act(async()=>{U(await api("/api/state","GET",undefined,secret));T(secret);S("");});}}>
        <label>Access token<input autoFocus type="password" required value={secret} onChange={e=>S(e.target.value)} autoComplete="current-password"/></label>
        <button disabled={busy}>Open workspace</button></form><a className="notices" href="/static/third-party.txt">Software licenses</a>{err&&<p className="error" role="alert">{err}</p>}</div></main>;
    const count=state.counts.reduce((n,r)=>n+r.n,0);
    return <div className="shell"><aside><div className="brand"><b>Λ</b> ARES</div><nav>{pages.map(name=><button key={name} aria-current={page===name?"page":undefined} onClick={()=>navigate(name)}>{name}</button>)}</nav>
        <div className="identity"><strong>{state.user.name}</strong><small>{state.user.role}</small><button onClick={()=>{setKind("");T("");U(null);F(null);V([]);D(null);P(pages[0]);E("");N("");}}>Sign out</button></div></aside>
        <main><header><div><small>Defense workspace</small><h1>{page}</h1></div><button className="outline" disabled={busy} onClick={()=>act(refresh)}>Refresh</button></header>
        {err&&<p className="error" role="alert">{err}</p>}{notice&&<p className="notice" role="status">{notice}</p>}
        {page==="Dashboard"&&<>
            <div className="stats">{[["Evidence records",count],["Defensive agents",state.agents.length],["Enabled schedules",state.schedules.filter(s=>s.enabled).length]].map(([k,v])=><div key={k}><small>{k}</small><strong>{v}</strong></div>)}</div>
            <section><div className="spread"><h2>Evidence by type</h2>
                <button className="outline" onClick={()=>{setKind("");navigate("Evidence");}}>View register</button></div>
                {state.counts.length ? <div className="evidence-mix">{state.counts.map(c=>
                    <button key={c.kind} onClick={()=>{setKind(c.kind);navigate("Evidence");}}>
                        <span>{c.kind}</span><meter aria-label={c.kind} min={0} max={count} value={c.n}/><strong>{c.n}</strong>
                    </button>)}</div> : <p>Imported evidence will appear here by record type.</p>}
            </section>
            {write&&<section><h2>Import evidence</h2><form className="line" onSubmit={e=>{e.preventDefault();if(file)act(async()=>{const r=await api("/api/import?fmt="+fmt+"&source="+encodeURIComponent(file.name),"POST",file);await refresh();N(r.added+" records added · "+r.duplicates+" duplicates");});}}>
            <label>Export format<select value={fmt} onChange={e=>M(e.target.value)}>{Object.entries({records:"Normalized JSON",eve:"Suricata EVE",burp:"Burp XML",nmap:"Nmap inventory XML",cyclonedx:"CycloneDX JSON",sarif:"SARIF JSON"}).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
            <label>Saved export<input required type="file" onChange={e=>L(e.target.files?.[0]??null)}/></label><button disabled={busy}>Import</button></form></section>}
            <h2>Agent directory</h2><div className="fleet">{["Governance","Detection","Analysis"].map(g=><section key={g}><h3>{g}</h3>{state.agents.filter(a=>a.group===g).map(a=><button className="agent" key={a.id} onClick={()=>{R(a.id);Q("Review "+a.name.toLowerCase()+" evidence.");navigate("Commander");}}><strong>{a.name}</strong><small>{a.tools.join(" · ").replaceAll("_"," ")}</small></button>)}</section>)}</div>
        </>}
        {page==="Evidence" && <EvidenceRegister token={token} kind={kind} counts={state.counts}
            onKind={setKind} open={id=>act(()=>openEvidence(id))}/>}
        {page==="Commander"&&<section><h2>Evidence review</h2><form onSubmit={e=>{e.preventDefault();act(async()=>{F(await api("/api/run","POST",JSON.stringify({question,agent:role||null,asset,use_model:ai}),token,true));await refresh();});}}>
            <label>Review request<textarea required maxLength={500} value={question} onChange={e=>Q(e.target.value)}/></label><div className="line"><label>Agent<select value={role} onChange={e=>R(e.target.value)}><option value="">Route by request</option>{state.agents.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
            <label>Asset filter<input value={asset} onChange={e=>A(e.target.value)} placeholder="All assets"/></label></div>
            <div className="actions"><label className="check"><input type="checkbox" checked={ai} onChange={e=>AI(e.target.checked)}/> Include local AI draft</label><button disabled={!write||busy}>{busy?"Reviewing…":"Run review"}</button></div></form></section>}
        {page==="Services" && <section><h2>Service health</h2>
            {services ? services.map(service => <article key={service.name}>
                <div className="spread"><strong>{service.name}</strong><span>{service.status}</span></div>
                <small>{service.detail}</small></article>) : !err && <p role="status">Checking services…</p>}
        </section>}
        {page==="Beacon"&&<section><h2>Activity stream</h2>{activity.length===0&&<p>No activity recorded.</p>}{activity.map(x=><article key={x.id}><small>{formatDate(x.ts)} · {x.actor}</small><strong>{x.event}</strong><code>{JSON.stringify(x.info)}</code></article>)}</section>}
        {page==="Scheduler"&&<section><h2>Recurring workflows</h2>{state.schedules.map(s=><article key={s.name}><div className="spread"><strong>{s.name}</strong><button className="outline" disabled={busy||state.user.role!=="admin"} onClick={()=>act(async()=>{await api("/api/schedules/"+encodeURIComponent(s.name)+"?enabled="+!s.enabled,"POST");await refresh();})}>{s.enabled?"Pause":"Enable"}</button></div><p>Every {s.interval} · {s.enabled?"Next "+formatDate(s.due):"Paused"}</p><small>Last run · {formatDate(s.last_run)}</small></article>)}</section>}
        {page==="Reports"&&<><section><h2>Saved reports</h2>{!state.reports.length&&<p>Completed reviews will appear here.</p>}{state.reports.map(r=><button key={r.id} className="row" onClick={()=>act(async()=>F(await api("/api/reports/"+r.id)))}>Report #{r.id}<span>{r.actor} · {formatDate(r.created)}</span></button>)}</section>
        <section><h2>Remediation tickets</h2>{!state.tickets.length&&<p>No tickets drafted.</p>}{state.tickets.map(t=><article key={t.id}><strong>Ticket #{t.id} · {t.state}</strong><small>Report #{t.report_id}</small><ul>{t.draft.map((s,i)=><li key={i}>{s.action}</li>)}</ul>
        {state.user.role==="admin"&&t.state!=="closed"&&<div className="actions">{t.state==="approved"&&<label>Closure evidence ID<input type="number" min="1" value={closure} onChange={e=>C(e.target.value)}/></label>}<button disabled={busy||(t.state==="approved"&&!closure)} onClick={()=>act(async()=>{await api("/api/tickets/"+t.id+(t.state==="draft"?"/approve":"/close?evidence_id="+Number(closure)),"POST");await refresh();})}>{t.state==="draft"?"Approve draft":"Record closure"}</button></div>}</article>)}</section></>}
        {report&&["Reports","Commander"].includes(page)&&<section><div className="spread"><h2>Report #{report.id}</h2><button className="outline" onClick={()=>exportReport(report)}>Export JSON</button></div><p>{report.question}</p>
        {report.model&&<article><small>Local AI · {report.model.status}</small><p>{report.model.text}</p>{report.model.sources.map(i=><button className="ref" key={i} onClick={()=>act(()=>openEvidence(i))}>#{i}</button>)}</article>}
        {report.reviews.map(r=><article key={r.agent}><small>{r.tool.replaceAll("_"," ")}</small><h3>{r.agent}</h3><p>{r.records} matching records · {r.next_step}</p><ul>{r.observations.map((o,i)=><li key={i}>{o}</li>)}</ul>{r.evidence.map(i=><button className="ref" key={i} onClick={()=>act(()=>openEvidence(i))}>#{i}</button>)}</article>)}
        {write&&report.reviews.some(r=>r.records>0)&&<button disabled={busy} onClick={()=>act(async()=>{const t=await api("/api/reports/"+report.id+"/tickets","POST");await refresh();N("Drafted ticket #"+t.id);})}>Draft remediation ticket</button>}</section>}
        {detail&&<dialog open><h2>Evidence record</h2><pre>{detail}</pre><button onClick={()=>D(null)}>Close</button></dialog>}</main></div>;
}
createRoot(document.getElementById("root")!).render(<App/>);
