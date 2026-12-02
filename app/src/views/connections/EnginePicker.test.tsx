import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { seventh, withSeventhProfile } from "../../test/seventh-engine";
import { EnginePicker } from "./EnginePicker";

test("the picker keeps an unregistered saved selection with its generated label", () => {
  withSeventhProfile(() => {
    const html = renderToStaticMarkup(
      <EnginePicker id="engine" value={seventh} onChange={() => {}} autoFocus={false} />,
    );
    expect(html).toContain('class="engine-trigger"');
    expect(html).toContain('aria-label="Seventh"');
    expect(html).toContain("<span>Seventh</span>");
  });
});
