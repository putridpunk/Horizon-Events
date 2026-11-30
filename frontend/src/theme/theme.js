import { useEffect, useState } from "react";

const KEY = "horizon-theme";
const listeners = new Set();

const normalise = (value) => (value === "dark" ? "dark" : "light");

export function getTheme() {
  return normalise(document.documentElement.getAttribute("data-theme"));
}

/** Apply the remembered theme (light unless the user chose dark). Never throws: storage may be blocked. */
export function initTheme() {
  let stored = null;
  try {
    stored = localStorage.getItem(KEY);
  } catch {
    /* blocked storage: stay on the default */
  }
  document.documentElement.setAttribute("data-theme", normalise(stored));
}

export function setTheme(value) {
  if (value !== "light" && value !== "dark") return;
  document.documentElement.setAttribute("data-theme", value);
  try {
    localStorage.setItem(KEY, value);
  } catch {
    /* the choice still applies for this session */
  }
  listeners.forEach((fn) => fn(value));
}

const WAVE_MS = 700;

/** Change the theme with a wave: the new theme spreads in a circle from `origin` (the toggle button). Falls back to
 *  an instant change where the browser has no view transitions, or when the user asked for less motion. */
export function setThemeWithWave(value, origin) {
  if (value !== "light" && value !== "dark") return;
  const root = document.documentElement;
  const calm = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (typeof document.startViewTransition !== "function" || calm || getTheme() === value) {
    setTheme(value);
    return;
  }
  const x = origin?.x ?? window.innerWidth / 2;
  const y = origin?.y ?? window.innerHeight / 2;
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  const transition = document.startViewTransition(async () => {
    setTheme(value);
    // let the interface (charts included) draw itself in the new theme before the new picture is taken
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  });
  transition.ready
    .then(() => {
      root.animate(
        { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
        { duration: WAVE_MS, easing: "cubic-bezier(0.22, 0.61, 0.36, 1)", pseudoElement: "::view-transition-new(root)" });
    })
    .catch(() => {}); // the change itself has already been made
}

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function useTheme() {
  const [theme, setCurrent] = useState(getTheme);
  useEffect(() => subscribe(setCurrent), []);
  return [theme, setTheme];
}
