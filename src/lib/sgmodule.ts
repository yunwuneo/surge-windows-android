function parsePairs(text: string): Map<string, string> {
  const pairs = new Map<string, string>();
  let start = 0;
  let depth = 0;
  let inQuotes = false;
  let escaped = false;

  const readPair = (end: number) => {
    const pair = text.slice(start, end);
    const colon = pair.indexOf(":");
    if (colon < 0) return;
    const key = pair.slice(0, colon).trim();
    const value = pair.slice(colon + 1).trim();
    pairs.set(key, value.length >= 2 && value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value);
  };

  // The Rust parser keeps escapes and only splits commas outside quotes and parentheses.
  for (let i = 0; i < text.length; i += 1) {
    const character = text[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\") escaped = true;
    else if (character === '"') inQuotes = !inQuotes;
    else if (!inQuotes && character === "(") depth += 1;
    else if (!inQuotes && character === ")") depth = Math.max(0, depth - 1);
    else if (!inQuotes && depth === 0 && character === ",") {
      readPair(i);
      start = i + 1;
    }
  }
  readPair(text.length);
  return pairs;
}

export function parseModuleArguments(moduleText: string) {
  const defaults = new Map<string, string>();
  let argumentsDesc: string | null = null;
  for (const rawLine of moduleText.split(/\r?\n/)) {
    const match = /^#!(arguments-desc|arguments)(.*)$/.exec(rawLine.trim());
    if (!match) continue;
    const value = match[2].replace(/^=+/, "").trim();
    if (match[1] === "arguments-desc") argumentsDesc = value;
    else parsePairs(value).forEach((defaultValue, key) => defaults.set(key, defaultValue));
  }
  return { defaults, argumentsDesc, descriptions: parsePairs(argumentsDesc ?? "") };
}
