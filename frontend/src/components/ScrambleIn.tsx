import { useEffect, useState } from "react";

export const CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+~|}{[]:;?><";
const rand = () => CHARS[Math.floor(Math.random() * CHARS.length)];

/** Entrance reveal: random glyphs run ahead of a left-to-right cursor. */
export default function ScrambleIn({ text, delay, triggered }: { text: string; delay: number; triggered: boolean }) {
  const [out, setOut] = useState<string | null>(null);

  useEffect(() => {
    if (!triggered) return;
    let interval: number | undefined;
    const timeout = window.setTimeout(() => {
      let cursor = 0;
      interval = window.setInterval(() => {
        cursor += 0.5;
        const revealed = Math.floor(cursor);
        let s = "";
        for (let i = 0; i < text.length; i++) {
          if (text[i] === " ") s += " ";
          else if (i < revealed) s += text[i];
          else if (i < revealed + 3) s += rand();
        }
        setOut(s);
        if (revealed >= text.length) {
          window.clearInterval(interval);
          setOut(text);
        }
      }, 25);
    }, delay);
    return () => {
      window.clearTimeout(timeout);
      window.clearInterval(interval);
    };
  }, [text, delay, triggered]);

  if (!triggered || out === null) return <>&nbsp;</>;
  return <>{out || " "}</>;
}
