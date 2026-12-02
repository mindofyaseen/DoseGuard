import React, { useEffect, useRef } from "react";

export const CursorSpotlight: React.FC = () => {
  const glowRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const isCoarse = window.matchMedia("(pointer: coarse)").matches;
    if (prefersReduced || isCoarse) return;

    let tx = window.innerWidth / 2;
    let ty = window.innerHeight / 2;
    let cx = tx;
    let cy = ty;
    let raf = 0;

    const onMove = (e: MouseEvent) => {
      tx = e.clientX;
      ty = e.clientY;
      const card = (e.target as HTMLElement | null)?.closest(".clinical-card") as HTMLElement | null;
      if (card) {
        const r = card.getBoundingClientRect();
        card.style.setProperty("--card-mx", `${e.clientX - r.left}px`);
        card.style.setProperty("--card-my", `${e.clientY - r.top}px`);
      }
    };

    const tick = () => {
      cx += (tx - cx) * 0.14;
      cy += (ty - cy) * 0.14;
      if (glowRef.current) {
        glowRef.current.style.transform = `translate3d(${cx - 170}px, ${cy - 170}px, 0)`;
      }
      raf = window.requestAnimationFrame(tick);
    };

    window.addEventListener("mousemove", onMove, { passive: true });
    raf = window.requestAnimationFrame(tick);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <div
      ref={glowRef}
      aria-hidden="true"
      className="no-print pointer-events-none fixed left-0 top-0 z-0 hidden h-[340px] w-[340px] rounded-full opacity-70 blur-3xl md:block"
      style={{
        background:
          "radial-gradient(circle, rgba(5,150,105,0.09) 0%, rgba(217,119,6,0.04) 45%, transparent 72%)",
      }}
    />
  );
};
