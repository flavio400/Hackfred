import { afterEach, describe, expect, test } from "bun:test";
import { copyText } from "../src/lib/clipboard";

const originalSpawn = Bun.spawn;

afterEach(() => {
  (Bun as any).spawn = originalSpawn;
});

describe("copy to clipboard", () => {
  test("prova gli appunti di sistema prima di OSC52 e riporta il successo reale", async () => {
    const calls: Array<{ cmd: string[]; text: string }> = [];
    let oscCalled = false;

    (Bun as any).spawn = (cmd: string[]) => {
      let text = "";
      return {
        stdin: {
          write: (chunk: string) => {
            text += chunk;
          },
          end: () => {},
        },
        exited: Promise.resolve(0).then(() => {
          calls.push({ cmd, text });
          return 0;
        }),
      };
    };

    const renderer: any = {
      copyToClipboardOSC52: () => {
        oscCalled = true;
        return false; // capability "unknown": non deve bastare per dire "copiato"
      },
    };

    await copyText(renderer, "GET / HTTP/1.1");

    expect(calls.length).toBe(1);
    expect(calls[0].cmd[0]).toBe("wl-copy");
    expect(calls[0].text).toBe("GET / HTTP/1.1");
    expect(oscCalled).toBe(true);
  });

  test("se gli appunti di sistema falliscono, OSC52 viene usato come fallback", async () => {
    let commands = 0;
    let oscCalled = false;

    (Bun as any).spawn = () => {
      commands++;
      return {
        stdin: { write: () => {}, end: () => {} },
        exited: Promise.resolve(1),
      };
    };

    const renderer: any = {
      copyToClipboardOSC52: () => {
        oscCalled = true;
        return true;
      },
    };

    await copyText(renderer, "testo");

    expect(commands).toBe(3);
    expect(oscCalled).toBe(true);
  });
});
