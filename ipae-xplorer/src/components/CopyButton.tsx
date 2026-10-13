import { Copy, Check } from 'lucide-react';
import { useState } from 'react';

export function CopyButton({ text, alwaysVisible = false }: { text: string; alwaysVisible?: boolean }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    e.preventDefault();
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  if (!text) return null;

  return (
    <button
      onClick={handleCopy}
      className={`${alwaysVisible ? 'opacity-60 hover:opacity-100' : 'opacity-0 group-hover:opacity-100'} p-1 hover:bg-[#252a3a] rounded-sm transition-all shrink-0`}
      title="Copy to clipboard"
    >
      {copied ? (
        <Check className="w-3 h-3 text-[#4ade80]" />
      ) : (
        <Copy className="w-3 h-3 text-[#6b7290]" />
      )}
    </button>
  );
}
