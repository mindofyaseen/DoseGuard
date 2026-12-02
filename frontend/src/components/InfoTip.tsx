import React, { useState } from "react";

interface InfoTipProps {
  term: string;
  explanation: string;
}

export const InfoTip: React.FC<InfoTipProps> = ({ term, explanation }) => {
  const [open, setOpen] = useState(false);

  return (
    <span
      className="relative inline-flex items-center"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((prev) => !prev)}
        aria-label={`Explain ${term}`}
        className="ml-1.5 inline-flex h-4 w-4 cursor-pointer items-center justify-center rounded-full border border-[#0F2419]/20 bg-[#F8FAF9] font-mono text-[10px] font-semibold text-[#526058] transition hover:border-[#059669] hover:bg-[#ecfdf5] hover:text-[#059669]"
      >
        ?
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute bottom-full left-1/2 z-40 mb-2 w-64 -translate-x-1/2 rounded-xl border border-[#0F2419]/15 bg-white p-3 text-left text-[11px] font-normal leading-relaxed text-[#0F2419] shadow-xl"
        >
          <span className="block font-semibold text-[#059669]">{term}</span>
          <span className="mt-0.5 block text-[#526058]">{explanation}</span>
        </span>
      )}
    </span>
  );
};
