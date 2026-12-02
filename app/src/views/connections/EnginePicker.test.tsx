import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../../gen/Engine";
import { EnginePicker } from "./EnginePicker";

test("the picker currently fails to render an unregistered saved selection", () => {
  // Landing 1: the saved selection has a neutral label and the picker remains usable.
  expect(() => renderToStaticMarkup(
    <EnginePicker id="engine" value={"unregistered" as Engine} onChange={() => {}} autoFocus={false} />,
  )).toThrow(TypeError);
});
