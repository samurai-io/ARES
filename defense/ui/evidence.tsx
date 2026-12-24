import React, {useEffect, useState} from "react";
import {requestJSON} from "./api";

type RecordSummary = {
    id: number; kind: string; title: string; asset: string; observed: string | null;
    severity: string; source: string;
};
type EvidencePage = {items: RecordSummary[]; next_before: number | null};
type Props = {
    token: string; kind: string; counts: {kind: string; n: number}[];
    onKind: (kind: string) => void; open: (id: number) => void;
};

export function EvidenceRegister({token, kind, counts, onKind, open}: Props) {
    const [history, setHistory] = useState<number[]>([]);
    const [result, setResult] = useState<EvidencePage | null>(null);
    const [error, setError] = useState("");
    const before = history.at(-1);
    useEffect(() => {
        let active = true;
        const query = new URLSearchParams();
        if (kind) query.set("kind", kind);
        if (before !== undefined) query.set("before", String(before));
        setResult(null);
        setError("");
        requestJSON("/api/evidence?" + query, token)
            .then(page => { if (active) setResult(page); })
            .catch(err => { if (active) setError(err.message); });
        return () => { active = false; };
    }, [token, kind, before, counts]);
    return <section>
        <div className="register-heading">
            <h2>Evidence register</h2>
            <label>Record type
                <select value={kind} onChange={e => {setHistory([]); onKind(e.target.value);}}>
                    <option value="">All records</option>
                    {counts.map(c => <option key={c.kind} value={c.kind}>{c.kind} ({c.n})</option>)}
                </select>
            </label>
        </div>
        {error && <p role="alert" className="error">{error}</p>}
        {!error && !result && <p role="status">Loading evidence…</p>}
        {result && (result.items.length === 0 ? <p>No imported evidence matches this view.</p> :
            <div className="register-scroll"><table className="register">
                <caption className="sr-only">Imported evidence, newest first</caption>
                <thead><tr><th>Evidence</th><th>Asset</th><th>Severity</th><th>Observed</th></tr></thead>
                <tbody>{result.items.map(row => <tr key={row.id}>
                    <td><button className="record-link" onClick={() => open(row.id)}>{row.title}</button>
                        <small>#{row.id} · {row.kind} · {row.source}</small></td>
                    <td>{row.asset || "—"}</td><td>{row.severity}</td>
                    <td>{row.observed ? new Date(row.observed).toLocaleString() : "—"}</td>
                </tr>)}</tbody>
            </table></div>)}
        {(history.length > 0 || result?.next_before != null) && <div className="pager">
            <button className="outline" disabled={!history.length} onClick={() => setHistory(h => h.slice(0, -1))}>Newer</button>
            <span>Page {history.length + 1}</span>
            <button className="outline" disabled={result?.next_before == null}
                onClick={() => {if (result?.next_before != null) setHistory([...history, result.next_before]);}}>Older</button>
        </div>}
    </section>;
}
