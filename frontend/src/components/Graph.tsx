import cytoscape, { Core, ElementDefinition } from "cytoscape";
import { useEffect, useRef } from "react";

export const KIND_COLORS: Record<string, string> = {
  entry: "#ef4444", host: "#60a5fa", service: "#a78bfa", url: "#34d399", tls_endpoint: "#2dd4bf", endpoint: "#6ee7b7",
  domain: "#fbbf24", finding: "#f97316", objective: "#dc2626", pivot: "#f472b6", mail_domain: "#fde68a",
  cloud_account: "#38bdf8", cloud_resource: "#7dd3fc", ad_domain: "#c084fc", identity_group: "#e879f9",
};

export function Graph({ elements, layout = "cose", highlight, onSelect, height = 560 }: {
  elements: ElementDefinition[]; layout?: string; highlight?: string[]; onSelect?: (data: any) => void; height?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core>();
  useEffect(() => {
    if (!ref.current) return;
    cy.current = cytoscape({
      container: ref.current,
      elements,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: "node",
          style: {
            "background-color": (n: any) => KIND_COLORS[n.data("kind")] ?? "#71717a",
            label: "data(short)", color: "#d4d4d8", "font-size": 8, "text-valign": "bottom", "text-margin-y": 3,
            width: (n: any) => 10 + (n.data("weight") ?? 1) * 4, height: (n: any) => 10 + (n.data("weight") ?? 1) * 4,
            "border-width": 1, "border-color": "#0e0e11", "text-wrap": "ellipsis", "text-max-width": "110px",
          },
        },
        { selector: "node[kind = 'objective']", style: { shape: "diamond" } },
        { selector: "node[kind = 'finding']", style: { shape: "round-triangle" } },
        { selector: "node[kind = 'entry']", style: { shape: "star", width: 26, height: 26 } },
        {
          selector: "edge",
          style: {
            width: (e: any) => 0.6 + (e.data("p") ?? 0.5) * 2.2, "line-color": "#3f3f46", "target-arrow-color": "#3f3f46",
            "target-arrow-shape": "triangle", "arrow-scale": 0.6, "curve-style": "bezier",
            "line-style": (e: any) => (String(e.data("basis") ?? "").includes("inferred") ? "dashed" : "solid"),
          },
        },
        { selector: ".hl", style: { "line-color": "#ef4444", "target-arrow-color": "#ef4444", "border-color": "#fca5a5", "border-width": 2, "z-index": 10 } },
        { selector: ".dim", style: { opacity: 0.18 } },
        { selector: ":selected", style: { "border-color": "#fff", "border-width": 2 } },
      ],
      layout: { name: layout, animate: false, padding: 20, nodeRepulsion: () => 9000, idealEdgeLength: () => 70 } as any,
    });
    cy.current.on("tap", "node", (e) => onSelect?.(e.target.data()));
    return () => cy.current?.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [elements, layout]);
  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().removeClass("hl dim");
    if (highlight?.length) {
      const set = new Set(highlight);
      c.nodes().forEach((n) => { if (!set.has(n.id())) n.addClass("dim"); else n.addClass("hl"); });
      for (let i = 0; i < highlight.length - 1; i++) {
        c.edges(`[source = "${CSS.escape(highlight[i])}"][target = "${CSS.escape(highlight[i + 1])}"]`).addClass("hl");
      }
      c.edges().not(".hl").addClass("dim");
    }
  }, [highlight, elements]);
  return <div ref={ref} style={{ height }} className="w-full rounded bg-ink-950" />;
}

export function Legend({ kinds }: { kinds: string[] }) {
  return (
    <div className="flex flex-wrap gap-3 text-[11px] text-zinc-400">
      {kinds.map((k) => (
        <span key={k} className="flex items-center gap-1">
          <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: KIND_COLORS[k] ?? "#71717a" }} />
          {k.replace(/_/g, " ")}
        </span>
      ))}
    </div>
  );
}
