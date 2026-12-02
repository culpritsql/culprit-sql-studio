/** This line belongs only to the current operation's error display. Workspace screenshots hide it. */
export function NativeErrorDetail({ text }: { text?: string }) {
  return text === undefined ? null : <span className="native-error-detail selectable" dir="auto">{text}</span>;
}
