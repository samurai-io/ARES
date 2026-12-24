import React from "react";

export function SafeMarkdown({ text }: { text: string }) {
  const blocks = (text || "").split(/\n{2,}/);
  const renderInline = (line: string, keyPrefix: string) => {
    const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
    return parts.map((part, i) => {
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        return <strong key={`${keyPrefix}-b-${i}`} className="font-semibold text-[#F2F4F8]">{part.slice(2, -2)}</strong>;
      }
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        return (
          <code key={`${keyPrefix}-c-${i}`} className="rounded border border-[#262D3D] bg-[#0B0D12] px-1.5 py-0.5 font-mono text-[12.5px] text-[#93C5FD]">
            {part.slice(1, -1)}
          </code>
        );
      }
      if (part.startsWith("*") && part.endsWith("*") && part.length > 2) {
        return <em key={`${keyPrefix}-i-${i}`} className="italic text-[#9AA3B2]">{part.slice(1, -1)}</em>;
      }
      return <React.Fragment key={`${keyPrefix}-t-${i}`}>{part}</React.Fragment>;
    });
  };
  return (
    <div className="space-y-2 text-sm leading-relaxed text-[#E2E6EE]">
      {blocks.map((block, bi) => {
        const lines = block.split("\n").filter((l) => l.trim().length > 0);
        if (!lines.length) return null;
        if (lines.every((l) => /^[-*]\s+/.test(l.trim()))) {
          return (
            <ul key={`blk-${bi}`} className="list-disc space-y-1 pl-5">
              {lines.map((l, li) => (
                <li key={`li-${bi}-${li}`}>{renderInline(l.trim().replace(/^[-*]\s+/, ""), `u-${bi}-${li}`)}</li>
              ))}
            </ul>
          );
        }
        if (lines.every((l) => /^\d+\.\s+/.test(l.trim()))) {
          return (
            <ol key={`blk-${bi}`} className="list-decimal space-y-1 pl-5">
              {lines.map((l, li) => (
                <li key={`ol-${bi}-${li}`}>{renderInline(l.trim().replace(/^\d+\.\s+/, ""), `o-${bi}-${li}`)}</li>
              ))}
            </ol>
          );
        }
        return (
          <p key={`blk-${bi}`} className="whitespace-pre-wrap">
            {lines.map((l, li) => (
              <React.Fragment key={`p-${bi}-${li}`}>
                {li > 0 && <br />}
                {renderInline(l, `p-${bi}-${li}`)}
              </React.Fragment>
            ))}
          </p>
        );
      })}
    </div>
  );
}
