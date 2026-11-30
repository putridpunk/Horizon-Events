import { useEffect, useState } from "react";
import { flushSync } from "react-dom";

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
const WAVE_KEY = "horizon-wave-always";

/** Whether the wave is shown even when the system asks for less motion (Windows: animation effects turned off). */
export function getWaveAlways() {
  try {
    return localStorage.getItem(WAVE_KEY) === "1";
  } catch {
    return false;
  }
}

export function setWaveAlways(value) {
  try {
    if (value) localStorage.setItem(WAVE_KEY, "1");
    else localStorage.removeItem(WAVE_KEY);
  } catch {
    /* blocked storage: the choice is lost on restart */
  }
}

/** Change the theme with a wave: the new theme spreads in a circle from `origin` (the toggle button). Falls back to
 *  an instant change where the browser has no view transitions, or when the user asked for less motion. */
export function setThemeWithWave(value, origin) {
  if (value !== "light" && value !== "dark") return;
  const root = document.documentElement;
  const calm = !getWaveAlways() && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (typeof document.startViewTransition !== "function" || calm || getTheme() === value) {
    setTheme(value);
    return;
  }
  const x = origin?.x ?? window.innerWidth / 2;
  const y = origin?.y ?? window.innerHeight / 2;
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  const transition = document.startViewTransition(async () => {
    // Draw the interface (charts included) in the new theme before the new picture is taken. The browser pauses
    // painting while it waits for this, so animation frames never fire here: update synchronously, then wait on a timer.
    flushSync(() => setTheme(value));
    await new Promise((resolve) => setTimeout(resolve, 60));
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
