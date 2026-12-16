import { expect, test } from "bun:test";
import { splitLead } from "./finding-summary";

test("the lead is the first sentence and the rest keeps every other word", () => {
  const text = "37.7 s of database time over the last day (23%). One query plans to read public.orders. It accounts for 23% of database time.";
  expect(splitLead(text, "en")).toEqual({
    lead: "37.7 s of database time over the last day (23%).",
    rest: "One query plans to read public.orders. It accounts for 23% of database time.",
  });
});

test("a sentence break inside a code span does not end the lead", () => {
  const text = "Keep only rows matching `orders.status = 'Done. Shipped'` here. Then index it.";
  expect(splitLead(text, "en")).toEqual({
    lead: "Keep only rows matching `orders.status = 'Done. Shipped'` here.",
    rest: "Then index it.",
  });
});

test("a single sentence has no rest", () => {
  expect(splitLead("Orders are read in full.", "en")).toEqual({ lead: "Orders are read in full.", rest: "" });
});

test("sentences follow the language's own punctuation", () => {
  expect(splitLead("全表扫描读取了订单。请添加索引。", "zh-Hans")).toEqual({ lead: "全表扫描读取了订单。", rest: "请添加索引。" });
});
