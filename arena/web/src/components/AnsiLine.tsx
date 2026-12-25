import React from "react";

type ColorCode = 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 90 | 91 | 92 | 93 | 94 | 95 | 96 | 97;

const COLOR_MAP: Record<ColorCode, string> = {
  30: "#71717a",
  31: "#ff1e38",
  32: "#10b981",
  33: "#f59e0b",
  34: "#38bdf8",
  35: "#c084fc",
  36: "#22d3ee",
  37: "#f4f4f7",
  90: "#71717a",
  91: "#ff1e38",
  92: "#10b981",
  93: "#f59e0b",
  94: "#38bdf8",
  95: "#c084fc",
  96: "#22d3ee",
  97: "#f4f4f7",
};

export interface AnsiSpan {
  text: string;
  color?: string;
  bold?: boolean;
}

const RESET = 0;
const BOLD = 1;

function parseSgrParameters(raw: string): number[] {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return [RESET];
  }
  return trimmed
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .map((part) => Number.parseInt(part, 10))
    .filter((value) => Number.isFinite(value));
}

export function parseAnsi(input: string): AnsiSpan[] {
  const spans: AnsiSpan[] = [];
  let currentText = "";
  let currentColor: string | undefined = undefined;
  let currentBold: boolean | undefined = undefined;

  const flush = (): void => {
    if (currentText.length > 0) {
      spans.push({
        text: currentText,
        ...(currentColor !== undefined ? { color: currentColor } : {}),
        ...(currentBold !== undefined ? { bold: currentBold } : {}),
      });
      currentText = "";
    }
  };

  const applyParameters = (params: number[]): void => {
    for (const param of params) {
      if (param === RESET) {
        currentColor = undefined;
        currentBold = undefined;
      } else if (param === BOLD) {
        currentBold = true;
      } else if (param >= 30 && param <= 37) {
        currentColor = COLOR_MAP[param as ColorCode];
      } else if (param >= 90 && param <= 97) {
        currentColor = COLOR_MAP[param as ColorCode];
      }
    }
  };

  const regex = /\x1b\[([0-9;]*)m/g;
  let match: RegExpExecArray | null;
  let lastIndex = 0;

  while ((match = regex.exec(input)) !== null) {
    const parameter = match[1];

    if (match.index > lastIndex) {
      currentText += input.slice(lastIndex, match.index);
      flush();
    }

    applyParameters(parseSgrParameters(parameter));
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < input.length) {
    currentText += input.slice(lastIndex);
  }

  flush();

  return spans;
}

export interface AnsiLineProps {
  text: string;
  className?: string;
}

const AnsiLine: React.FC<AnsiLineProps> = ({ text, className }) => {
  const spans = parseAnsi(text);

  return (
    <span className={className} data-ansi-line>
      {spans.map((span, index) => {
        const style: React.CSSProperties = {
          color: span.color,
          fontWeight: span.bold ? "bold" : undefined,
        };

        return (
          <span key={index} style={style}>
            {span.text}
          </span>
        );
      })}
    </span>
  );
};

export default AnsiLine;
