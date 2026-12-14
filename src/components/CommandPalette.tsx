import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, CornerDownLeft, Search } from "lucide-react";
import { cn, EmptyState } from "./ui";

export interface PaletteCommand {
  id: string;
  label: string;
  keywords?: string;
  detail?: string;
  shortcut?: string;
  icon?: ReactNode;
  searchOnly?: boolean;
  run: () => void;
}

export interface PaletteGroup {
  title: string;
  commands: PaletteCommand[];
}

function matches(term: string, haystack: string): boolean {
  if (haystack.includes(term)) return true;
  let index = 0;
  for (const char of haystack) {
    if (char === term[index] && ++index === term.length) return true;
  }
  return false;
}

const normalize = (text: string) => text.normalize("NFKC").toLowerCase().trim();

export function CommandPalette({ groups, onClose }: { groups: PaletteGroup[]; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const activeOption = useRef<HTMLDivElement>(null);
  const pressedBackdrop = useRef(false);
  const [query, setQuery] = useState("");
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const listId = useId();
  const normalizedQuery = normalize(query);
  const terms = normalizedQuery.split(/\s+/).filter(Boolean);
  const visibleGroups = groups.map(({ title, commands }) => ({
    title,
    commands: commands.filter(({ label, keywords, detail, searchOnly }) => {
      if (!terms.length) return !searchOnly;
      const fields = [label, detail ?? "", ...(keywords?.split(/\s+/) ?? [])].map(normalize);
      return terms.every((term) => fields.some((field) => matches(term, field)));
    }),
  })).filter(({ commands }) => commands.length);
  const commands = visibleGroups.flatMap((group) => group.commands);
  const highlightedIndex = commands.findIndex(({ id }) => id === highlighted);
  const exactIndex = normalizedQuery ? commands.findIndex(({ label }) => normalize(label) === normalizedQuery) : -1;
  const selectedIndex = highlightedIndex >= 0 ? highlightedIndex : Math.max(0, exactIndex);
  const selected = commands[selectedIndex];

  useEffect(() => {
    const modal = dialog.current;
    modal?.showModal();
    input.current?.focus();
    return () => modal?.close();
  }, []);

  useEffect(() => {
    activeOption.current?.scrollIntoView({ block: "nearest" });
  }, [selected?.id, selectedIndex]);

  function dismiss() {
    dialog.current?.close();
    onClose();
  }

  function execute(command: PaletteCommand) {
    dismiss();
    command.run();
  }

  let optionIndex = 0;
  return (
    <dialog
      ref={dialog}
      aria-label="搜索或命令"
      className="fixed inset-x-0 top-[min(10vh,4rem)] mx-auto max-h-[min(35rem,calc(100%-min(10vh,4rem)-1rem))] w-[min(34rem,calc(100%-2rem))] overflow-hidden rounded-panel border border-outline-strong bg-panel-solid text-primary shadow-overlay open:flex open:flex-col"
      onCancel={(event) => {
        event.preventDefault();
        dismiss();
      }}
      onPointerDown={(event) => {
        const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
        pressedBackdrop.current = event.target === dialog.current &&
          (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom);
      }}
      onClick={(event) => {
        if (pressedBackdrop.current && event.target === dialog.current) dismiss();
      }}
    >
      <div className="flex shrink-0 items-center gap-3 border-b border-separator px-4 py-3">
        <Search aria-hidden="true" className="size-4 shrink-0 text-accent-fg" />
        <input
          ref={input}
          role="combobox"
          aria-label="搜索命令"
          aria-expanded="true"
          aria-controls={listId}
          aria-activedescendant={selected ? `${listId}-${selectedIndex}` : undefined}
          aria-autocomplete="list"
          className="min-w-0 flex-1 rounded-sm bg-transparent px-1.5 py-0.5 text-body max-md:text-[16px] placeholder:text-tertiary"
          placeholder="搜索页面、配置或命令"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setHighlighted(null);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || !commands.length) return;
            if (event.key === "ArrowDown" || event.key === "ArrowUp") {
              event.preventDefault();
              const offset = event.key === "ArrowDown" ? 1 : -1;
              setHighlighted(commands[(selectedIndex + offset + commands.length) % commands.length].id);
            } else if (event.key === "Enter" && selected) {
              event.preventDefault();
              execute(selected);
            }
          }}
        />
        <kbd className="hidden rounded-sm border border-outline-strong bg-surface px-1.5 py-0.5 font-mono text-caption text-secondary md:inline">Esc</kbd>
      </div>
      <div id={listId} role="listbox" aria-label="命令" className="min-h-0 flex-1 overflow-y-auto px-2 py-2">
        {!commands.length && <EmptyState title="没有匹配的命令" />}
        {visibleGroups.map(({ title, commands: groupCommands }) => (
          <div key={title} role="group" aria-label={title} className="mb-2 last:mb-0">
            <div aria-hidden="true" className="px-2 pt-1 pb-1.5 text-caption font-semibold text-secondary">{title}</div>
            {groupCommands.map((command, groupIndex) => {
              const index = optionIndex++;
              const active = index === selectedIndex;
              return (
                <div
                  key={command.id}
                  id={`${listId}-${index}`}
                  ref={active ? activeOption : undefined}
                  role="option"
                  aria-selected={active}
                  onMouseMove={() => setHighlighted(command.id)}
                  onMouseDown={(event) => event.preventDefault()}
                  onClick={() => execute(command)}
                  className={cn("flex min-h-8 max-md:min-h-11 cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1 text-body",
                    groupIndex === 0 && "scroll-mt-6", active && "bg-selected-soft text-accent-fg")}
                >
                  {command.icon && <span className="shrink-0">{command.icon}</span>}
                  <span className="min-w-0 flex-1 truncate">{command.label}</span>
                  {command.detail && <span className="max-w-40 truncate text-caption text-secondary">{command.detail}</span>}
                  {command.shortcut && <kbd className="hidden shrink-0 font-mono text-caption text-secondary md:inline">{command.shortcut}</kbd>}
                </div>
              );
            })}
          </div>
        ))}
      </div>
      <footer className="hidden shrink-0 items-center gap-3 border-t border-separator px-4 py-2 text-caption text-secondary md:flex">
        <span className="flex items-center gap-0.5"><ArrowUp className="size-3" /><ArrowDown className="size-3" />选择</span>
        <span className="flex items-center gap-1"><CornerDownLeft className="size-3" />执行</span>
      </footer>
    </dialog>
  );
}
