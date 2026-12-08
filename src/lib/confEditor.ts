type HostEntry = { pattern: string; value: string };

interface ConfLine {
  text: string;
  eol: string;
  section: string;
  heading: boolean;
}

function splitComment(text: string): [string, string] {
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (quoted && char === "\\") {
      index++;
      continue;
    }
    if (char === '"') quoted = !quoted;
    if (!quoted && index > 0 && /[ \t]/.test(text[index - 1]) &&
      (char === "#" || char === ";" || text.startsWith("//", index))) {
      const value = text.slice(0, index).trimEnd();
      return [value, text.slice(value.length)];
    }
  }
  return [text, ""];
}

function readConf(raw: string) {
  const bom = raw.startsWith("\uFEFF") ? "\uFEFF" : "";
  let section = "";
  const lines = (raw.slice(bom.length).match(/[^\r\n]*(?:\r\n|\n|\r)|[^\r\n]+$/g) ?? []).map((line): ConfLine => {
    const eol = /\r\n$|\n$|\r$/.exec(line)?.[0] ?? "";
    const text = line.slice(0, line.length - eol.length);
    const header = /^\[([^\]]+)\]$/.exec(splitComment(text.trim())[0].trimEnd());
    if (header) section = header[1].trim().toLowerCase();
    return { text, eol, section, heading: Boolean(header) };
  });
  const eol = lines.find((line) => line.eol)?.eol ?? "\n";
  const hadFinalEol = Boolean(lines.at(-1)?.eol);
  return { bom, lines, eol, hadFinalEol };
}

function assignment(text: string) {
  if (/^\s*(?:#|;|\/\/)/.test(text)) return null;
  const [code, comment] = splitComment(text);
  const equals = code.indexOf("=");
  if (equals < 0 || !code.slice(0, equals).trim()) return null;
  const rawValue = code.slice(equals + 1);
  const indent = /^\s*/.exec(text)![0];
  return {
    key: code.slice(0, equals).trim(),
    value: rawValue.trim(),
    replace(value: string, key = code.slice(0, equals).trim()) {
      if (value === rawValue.trim() && key === code.slice(0, equals).trim()) return text;
      const start = rawValue.match(/^\s*/)?.[0] ?? "";
      const end = rawValue.trim() ? rawValue.match(/\s*$/)?.[0] ?? "" : "";
      const beforeEquals = code.slice(0, equals).trimEnd().length;
      return indent + key + code.slice(beforeEquals, equals + 1) + (start || (!rawValue && comment ? " " : "")) + value + end + comment;
    },
    remove() { return comment ? indent + comment.trimStart() : null; },
  };
}

function addLines(conf: ReturnType<typeof readConf>, section: string, title: string, values: string[]) {
  if (!values.length) return;
  const { lines, eol, hadFinalEol } = conf;
  let heading = -1;
  lines.forEach((line, index) => { if (line.heading && line.section === section) heading = index; });
  let index = heading < 0 ? lines.length : lines.findIndex((line, i) => i > heading && line.heading);
  if (index < 0) index = lines.length;
  if (heading >= 0) {
    while (index > heading + 1 && !lines[index - 1].text.trim()) index--;
  }
  if (index > 0 && !lines[index - 1].eol) lines[index - 1].eol = eol;
  const inserted = heading < 0
    ? [...(index && lines[index - 1].text.trim() ? [""] : []), "[" + title + "]", ...values]
    : values;
  lines.splice(index, 0, ...inserted.map((text, i) => ({
    text, section, heading: false,
    eol: index === lines.length && i === inserted.length - 1 && !hadFinalEol ? "" : eol,
  })));
}

function renderConf({ bom, lines }: ReturnType<typeof readConf>) {
  return bom + lines.map(({ text, eol }) => text + eol).join("");
}

function updateKeys(raw: string, title: string, updates: Record<string, string | null>): string {
  const conf = readConf(raw);
  const section = title.toLowerCase();
  const canonical = (key: string) => section === "general" && key === "doh-server" ? "encrypted-dns-server" : key;
  const changes = new Map(Object.entries(updates).map(([key, value]) => [canonical(key.toLowerCase()), value]));
  if (!changes.size) return raw;

  const last = new Map<string, number>();
  const parsed = conf.lines.map((line, index) => {
    const entry = line.section === section && !line.heading ? assignment(line.text) : null;
    if (entry) last.set(canonical(entry.key.toLowerCase()), index);
    return entry;
  });
  conf.lines = conf.lines.flatMap((line, index) => {
    const entry = parsed[index];
    if (!entry) return [line];
    const key = canonical(entry.key.toLowerCase());
    const value = changes.get(key);
    if (value === undefined) return [line];
    const text = value !== null && last.get(key) === index ? entry.replace(value) : entry.remove();
    return text === null ? [] : [{ ...line, text }];
  });
  addLines(conf, section, title, Array.from(changes).flatMap(([key, value]) =>
    value !== null && !last.has(key) ? [key + " = " + value] : []
  ));
  return renderConf(conf);
}

export function updateGeneralKeys(raw: string, updates: Record<string, string | null>): string {
  return updateKeys(raw, "General", updates);
}

export function updateMitmKeys(raw: string, updates: Record<string, string | null>): string {
  return updateKeys(raw, "MITM", updates);
}

export function readHostSection(raw: string): HostEntry[] {
  return readConf(raw).lines.flatMap((line) => {
    const entry = line.section === "host" && !line.heading ? assignment(line.text) : null;
    return entry ? [{ pattern: entry.key, value: entry.value }] : [];
  });
}

export function replaceHostSection(raw: string, entries: HostEntry[]): string {
  const conf = readConf(raw);
  const remaining = [...entries];
  conf.lines = conf.lines.flatMap((line) => {
    const entry = line.section === "host" && !line.heading ? assignment(line.text) : null;
    if (!entry) return [line];
    const next = remaining[0];
    if (!next || !remaining.some(({ pattern }) => pattern === entry.key)) {
      const text = entry.remove();
      return text === null ? [] : [{ ...line, text }];
    }
    remaining.shift();
    return [{ ...line, text: entry.replace(next.value, next.pattern) }];
  });
  addLines(conf, "host", "Host", remaining.map(({ pattern, value }) => pattern + " = " + value));
  return renderConf(conf);
}
