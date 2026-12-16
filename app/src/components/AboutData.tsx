import { Children, type ReactNode } from "react";
import { type ReadSource, readQualification, readReason } from "../lib/source-coverage";
import { AboutFold } from "./ui/AboutFold";

/**
 * The provenance of a piece of evidence: how each source's read went and why, its limitations, and any further
 * notes (source, scope, period) given as children. Nothing at all when there is nothing to say.
 *
 * One source's state is already its panel's coverage tag, so states are listed only when there are several.
 */
export function AboutData({ sources = [], limitations = [], showUnknown = false, children }: {
  sources?: ReadSource[];
  limitations?: string[];
  showUnknown?: boolean;
  children?: ReactNode;
}) {
  const many = sources.length > 1;
  const named = (source: ReadSource, text: string) => (many ? `${source.source} · ${text}` : text);
  const lines = [
    ...Children.toArray(children),
    ...(many ? sources.flatMap((source) => {
      const text = readQualification(source.state);
      return text ? [<p key={`state:${source.source}`}>{named(source, text)}</p>] : [];
    }) : []),
    ...sources.flatMap((source) => {
      const text = readReason(source, showUnknown);
      return text ? [<p key={`reason:${source.source}`}>{named(source, text)}</p>] : [];
    }),
    ...limitations.map((limitation, index) => <p key={`limit:${index}`}>{limitation}</p>),
  ];
  return lines.length > 0 ? <AboutFold>{lines}</AboutFold> : null;
}
