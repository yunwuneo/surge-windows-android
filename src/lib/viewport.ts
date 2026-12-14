import { useEffect, useState } from "react";

export type Breakpoint = "mobile" | "tablet" | "desktop";

function readBreakpoint(): Breakpoint {
  if (typeof window === "undefined") return "desktop";
  if (window.matchMedia("(min-width: 1024px)").matches) return "desktop";
  if (window.matchMedia("(min-width: 768px)").matches) return "tablet";
  return "mobile";
}

export function useBreakpoint(): Breakpoint {
  const [bp, setBp] = useState<Breakpoint>(readBreakpoint);

  useEffect(() => {
    const md = window.matchMedia("(min-width: 768px)");
    const lg = window.matchMedia("(min-width: 1024px)");
    const update = () => setBp(lg.matches ? "desktop" : md.matches ? "tablet" : "mobile");
    update();
    md.addEventListener("change", update);
    lg.addEventListener("change", update);
    return () => {
      md.removeEventListener("change", update);
      lg.removeEventListener("change", update);
    };
  }, []);

  return bp;
}

export interface VisualViewportState {
  keyboardOpen: boolean;
  viewportHeight: number | null;
  offsetTop: number;
}

/** Tracks mobile soft keyboard height using `window.visualViewport` so bottom tab bars hide and save bars stick. */
export function useVisualViewportKeyboard(): VisualViewportState {
  const [state, setState] = useState<VisualViewportState>({
    keyboardOpen: false,
    viewportHeight: null,
    offsetTop: 0,
  });

  useEffect(() => {
    const vv = window.visualViewport;
    if (!vv) return;

    const coarseMedia = window.matchMedia("(pointer: coarse)");

    const update = () => {
      const touchOrCompact = coarseMedia.matches || window.innerWidth < 960;
      const scale = vv.scale || 1;
      const isZoomed = scale > 1.05;
      const shrunk = window.innerHeight - vv.height * scale;
      const keyboardOpen = touchOrCompact && !isZoomed && shrunk > 120;
      const viewportHeight = Math.round(vv.height);
      const maxOffset = Math.max(0, Math.round(window.innerHeight - vv.height));
      const offsetTop = isZoomed ? 0 : Math.max(0, Math.min(Math.round(vv.offsetTop), maxOffset));
      setState((prev) =>
        prev.keyboardOpen === keyboardOpen &&
        prev.viewportHeight === viewportHeight &&
        prev.offsetTop === offsetTop
          ? prev
          : { keyboardOpen, viewportHeight, offsetTop }
      );
    };

    update();
    vv.addEventListener("resize", update);
    vv.addEventListener("scroll", update);
    window.addEventListener("resize", update);
    coarseMedia.addEventListener("change", update);
    return () => {
      vv.removeEventListener("resize", update);
      vv.removeEventListener("scroll", update);
      window.removeEventListener("resize", update);
      coarseMedia.removeEventListener("change", update);
    };
  }, []);

  return state;
}
