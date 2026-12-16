import { Info } from "lucide-react";
import { Popover } from "./Popover";
import "./info-tip.css";

/**
 * ⓘ beside a heading or a line: how the numbers were measured and what they can't say, out of the running text. The
 * text, one paragraph or several, shows on hover and opens on click or Enter; `label` names the button and its panel.
 */
export function InfoTip({ text, label }: { text: string | readonly string[]; label: string }) {
  const paragraphs = (typeof text === "string" ? [text] : text).filter(Boolean);
  return (
    <span className="info-tip" title={paragraphs.join("\n\n")}>
      <Popover label={label} triggerClassName="info-tip-button" trigger={<Info size={13} role="img" aria-label={label} />}>
        {paragraphs.map((paragraph) => (
          <p key={paragraph} className="info-tip-text">
            {paragraph}
          </p>
        ))}
      </Popover>
    </span>
  );
}
