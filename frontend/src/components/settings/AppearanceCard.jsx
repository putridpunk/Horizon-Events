import { useState } from "react";
import { getWaveAlways, setWaveAlways } from "../../theme/theme.js";

/** How the interface looks and moves. The wave when the theme changes follows the system's "less motion" setting
 *  unless this is ticked. */
export default function AppearanceCard() {
  const [always, setAlways] = useState(getWaveAlways);
  return (
    <section className="card">
      <h2>Appearance</h2>
      <div className="settings-form">
        <label className="check">
          <input type="checkbox" checked={always}
            onChange={(e) => { setWaveAlways(e.target.checked); setAlways(e.target.checked); }} />
          Show the wave when changing theme, even if Windows has animation effects turned off
        </label>
      </div>
    </section>
  );
}
