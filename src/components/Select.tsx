import {
  Children,
  Fragment,
  isValidElement,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

/**
 * Custom dropdown that is a drop-in replacement for the native <select>:
 * keep the same <option> children and an `onChange` that reads `e.target.value`.
 */

interface OptionData {
  value: string;
  label: ReactNode;
  disabled: boolean;
}

export interface SelectChangeEvent {
  target: { value: string };
}

export interface SelectProps {
  value: string | number;
  onChange?: (e: SelectChangeEvent) => void;
  disabled?: boolean;
  placeholder?: string;
  /** Classes for the trigger button (same classes the native select used). */
  className?: string;
  /** Classes for the dropdown panel. */
  menuClassName?: string;
  "aria-label"?: string;
  children?: ReactNode;
}

const LAYOUT_TOKEN = /^(w-|min-w-|max-w-|flex-|shrink|grow|basis-|self-|col-|row-|m[trblxy]?-)/;
const MENU_MAX_HEIGHT = 256;
const MENU_GAP = 6;

function collectOptions(children: ReactNode, out: OptionData[] = []): OptionData[] {
  Children.forEach(children, (child) => {
    if (!isValidElement(child)) return;
    const el = child as ReactElement<{
      value?: string | number;
      disabled?: boolean;
      children?: ReactNode;
    }>;
    if (el.type === Fragment) {
      collectOptions(el.props.children, out);
    } else if (el.type === "option") {
      const label = el.props.children;
      out.push({
        value: el.props.value !== undefined ? String(el.props.value) : textOf(label),
        label,
        disabled: !!el.props.disabled,
      });
    }
  });
  return out;
}

function textOf(node: ReactNode): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  return "";
}

/** One look for every select in the app. Callers only choose the layout (width, margins) and
 *  whether it is compact; colors, borders, padding and text size are not theirs to change. */
const TRIGGER_BASE =
  "rounded-xl border border-zinc-800/80 bg-black text-zinc-200 hover:border-zinc-700 focus:border-cyan-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-40";
const TRIGGER_NORMAL = `${TRIGGER_BASE} px-3.5 py-2.5 text-xs`;
const TRIGGER_COMPACT = `${TRIGGER_BASE} px-3 py-1.5 text-xs`;

function splitClasses(className: string) {
  const layout: string[] = [];
  const rest: string[] = [];
  for (const token of className.split(/\s+/).filter(Boolean)) {
    (LAYOUT_TOKEN.test(token) ? layout : rest).push(token);
  }
  const compact = rest.some((t) => t === "py-1.5" || t === "py-1");
  return { layout: layout.join(" "), rest: compact ? TRIGGER_COMPACT : TRIGGER_NORMAL };
}

export default function Select({
  value,
  onChange,
  disabled = false,
  placeholder = "Select…",
  className = "",
  menuClassName = "",
  "aria-label": ariaLabel,
  children,
}: SelectProps) {
  const options = useMemo(() => collectOptions(children), [children]);
  const current = String(value);
  const selectedIndex = options.findIndex((o) => o.value === current);
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [pos, setPos] = useState<{
    left: number;
    width: number;
    top?: number;
    bottom?: number;
    maxHeight: number;
  } | null>(null);

  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const typeahead = useRef({ text: "", timer: 0 });
  const listId = useId();

  const { layout, rest } = useMemo(() => splitClasses(className), [className]);

  const close = useCallback((refocus: boolean) => {
    setOpen(false);
    if (refocus) triggerRef.current?.focus();
  }, []);

  const choose = useCallback(
    (index: number) => {
      const opt = options[index];
      if (!opt || opt.disabled) return;
      if (opt.value !== current) onChange?.({ target: { value: opt.value } });
      close(true);
    },
    [options, current, onChange, close],
  );

  const firstEnabled = useCallback(
    (from: number, step: 1 | -1) => {
      if (options.length === 0) return -1;
      let i = from;
      for (let n = 0; n < options.length; n++) {
        i = (i + step + options.length) % options.length;
        if (!options[i].disabled) return i;
      }
      return -1;
    },
    [options],
  );

  const openMenu = useCallback(() => {
    if (disabled) return;
    setActive(selectedIndex >= 0 ? selectedIndex : firstEnabled(-1, 1));
    setOpen(true);
  }, [disabled, selectedIndex, firstEnabled]);

  // Position the panel relative to the trigger; flip upwards when there is no room below.
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const el = triggerRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      const below = window.innerHeight - r.bottom - MENU_GAP - 8;
      const above = r.top - MENU_GAP - 8;
      const flip = below < Math.min(MENU_MAX_HEIGHT, 160) && above > below;
      setPos(
        flip
          ? {
              left: r.left,
              width: r.width,
              bottom: window.innerHeight - r.top + MENU_GAP,
              maxHeight: Math.min(MENU_MAX_HEIGHT, above),
            }
          : {
              left: r.left,
              width: r.width,
              top: r.bottom + MENU_GAP,
              maxHeight: Math.min(MENU_MAX_HEIGHT, below),
            },
      );
    };
    place();
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [open]);

  // Close on outside press or when something other than the panel scrolls.
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (triggerRef.current?.contains(t) || menuRef.current?.contains(t)) return;
      setOpen(false);
    };
    const onScroll = (e: Event) => {
      if (menuRef.current?.contains(e.target as Node)) return;
      setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open]);

  // Keep the highlighted option visible.
  useEffect(() => {
    if (!open || active < 0) return;
    menuRef.current
      ?.querySelector<HTMLElement>(`[data-index="${active}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [open, active, pos]);

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  useEffect(() => {
    const state = typeahead.current;
    return () => window.clearTimeout(state.timer);
  }, []);

  const onKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;

    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
        e.preventDefault();
        openMenu();
      }
      return;
    }

    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        setActive((i) => firstEnabled(i, 1));
        break;
      case "ArrowUp":
        e.preventDefault();
        setActive((i) => firstEnabled(i < 0 ? 0 : i, -1));
        break;
      case "Home":
        e.preventDefault();
        setActive(firstEnabled(-1, 1));
        break;
      case "End":
        e.preventDefault();
        setActive(firstEnabled(0, -1));
        break;
      case "Enter":
      case " ":
        e.preventDefault();
        choose(active);
        break;
      case "Escape":
        e.preventDefault();
        e.stopPropagation();
        close(true);
        break;
      case "Tab":
        setOpen(false);
        break;
      default:
        if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
          const state = typeahead.current;
          window.clearTimeout(state.timer);
          state.text += e.key.toLowerCase();
          state.timer = window.setTimeout(() => (state.text = ""), 600);
          const labelOf = (o: OptionData) => (textOf(o.label) || o.value).toLowerCase();
          const start = active >= 0 ? active : 0;
          const order = [...options.keys()].map((n) => (start + n + (state.text.length > 1 ? 0 : 1)) % options.length);
          const hit = order.find((i) => !options[i].disabled && labelOf(options[i]).startsWith(state.text));
          if (hit !== undefined) setActive(hit);
        }
    }
  };

  const menu =
    open && pos
      ? createPortal(
          <ul
            ref={menuRef}
            id={listId}
            role="listbox"
            aria-label={ariaLabel}
            style={{
              position: "fixed",
              left: pos.left,
              width: pos.width,
              top: pos.top,
              bottom: pos.bottom,
              maxHeight: pos.maxHeight,
            }}
            className={`z-200 overflow-y-auto rounded-xl border border-zinc-800 bg-[#09090d] p-1 shadow-2xl shadow-black/60 ring-1 ring-white/5 ${menuClassName}`}
          >
            {options.length === 0 && (
              <li className="px-3 py-2 text-xs text-zinc-500">No options</li>
            )}
            {options.map((opt, i) => {
              const isSelected = i === selectedIndex;
              const isActive = i === active;
              return (
                <li
                  key={`${opt.value}-${i}`}
                  id={`${listId}-${i}`}
                  data-index={i}
                  role="option"
                  aria-selected={isSelected}
                  aria-disabled={opt.disabled || undefined}
                  onMouseEnter={() => !opt.disabled && setActive(i)}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => choose(i)}
                  className={`flex items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-xs transition-colors ${
                    opt.disabled
                      ? "cursor-not-allowed text-zinc-600"
                      : isActive
                        ? "cursor-pointer bg-cyan-500/10 text-cyan-200"
                        : isSelected
                          ? "cursor-pointer text-cyan-300"
                          : "cursor-pointer text-zinc-300"
                  }`}
                >
                  <span className="min-w-0 flex-1 truncate">{opt.label}</span>
                  {isSelected && <Check className="h-3.5 w-3.5 shrink-0 text-cyan-400" />}
                </li>
              );
            })}
          </ul>,
          document.body,
        )
      : null;

  return (
    <div className={`relative ${layout}`}>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && active >= 0 ? `${listId}-${active}` : undefined}
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => (open ? close(false) : openMenu())}
        onKeyDown={onKeyDown}
        className={`flex w-full items-center justify-between gap-2 text-left transition-colors ${rest}`}
      >
        <span className={`min-w-0 flex-1 truncate ${selected ? "" : "text-zinc-500"}`}>
          {selected ? selected.label : placeholder}
        </span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>
      {menu}
    </div>
  );
}
