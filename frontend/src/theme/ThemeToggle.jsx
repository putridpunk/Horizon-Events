import Icon from "../components/ui/Icon.jsx";
import { setThemeWithWave, useTheme } from "./theme.js";

export default function ThemeToggle() {
  const [theme] = useTheme();
  const target = theme === "dark" ? "light" : "dark";
  return (
    <button className="icon-button" aria-label={`Switch to ${target} theme`} title={`Switch to ${target} theme`}
      onClick={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        setThemeWithWave(target, { x: box.left + box.width / 2, y: box.top + box.height / 2 });
      }}>
      <Icon name={theme === "dark" ? "sun" : "moon"} />
    </button>
  );
}
