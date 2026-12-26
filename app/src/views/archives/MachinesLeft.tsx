import { nativeTextPreview } from "../../components/NativeObservationFields";
import type { LocalizedText } from "../../gen/LocalizedText";

/** What the machines below a server had left, in the words of its engine. No sentence says who used it. */
export function MachinesLeft({ title, said }: { title: string; said: LocalizedText[] | undefined }) {
  if (said == null || said.length === 0) return null;
  return <section>
    <h4>{title}</h4>
    {said.map((sentence, index) => <p key={index}>{nativeTextPreview(sentence.text, 2000)}</p>)}
  </section>;
}
