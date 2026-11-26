import type { CliRenderer } from "@opentui/core";
import { decodePasteBytes, stripAnsiSequences } from "@opentui/core";

export function setupPaste(renderer: CliRenderer) {
  renderer.keyInput.on("paste", (event) => {
    const editor = renderer.currentFocusedEditor;
    if (!editor) return;

    let text = "";
    try {
      text = stripAnsiSequences(decodePasteBytes(event.bytes));
    } catch {
      return;
    }
    text = text.replace(/\r\n?/g, "\n");
    if (!text) return;

    editor.insertText(text);
    event.preventDefault();
  });
}
