import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { Pager, usePage } from "../components/ui/Pager";

function Paged({ items, size }: { items: string[]; size?: number }) {
  const page = usePage(items, size);
  return <div><ul>{page.shown.map((item) => <li key={item}>{item}</li>)}</ul><Pager {...page.pager} /></div>;
}

const items = Array.from({ length: 23 }, (_, index) => `item-${index}`);

test("a paged list shows its first page and a pager naming the range", () => {
  const html = renderToStaticMarkup(<Paged items={items} />);
  expect(html.match(/<li>/g)).toHaveLength(10);
  expect(html).toContain("item-9");
  expect(html).not.toContain("item-10<");
  expect(html).toContain("1–10 of 23");
});

test("a list that fits on one page has no pager", () => {
  const html = renderToStaticMarkup(<Paged items={items.slice(0, 4)} />);
  expect(html.match(/<li>/g)).toHaveLength(4);
  expect(html).not.toContain("<nav");
});

test("the page size is the caller's", () => {
  expect(renderToStaticMarkup(<Paged items={items} size={25} />).match(/<li>/g)).toHaveLength(23);
});
