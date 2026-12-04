import { useEffect, useState } from "react";
import { CHARS } from "./ScrambleIn";

const rand = () => CHARS[Math.floor(Math.random() * CHARS.length)];

/** Hover scramble: everything scrambles, then resolves left-to-right at 4 frames per character. */
export default function ScrambleText({ text, isHovered, className }: { text: string; isHovered: boolean; className?: string }) {
  const [out, setOut] = useState(text);

  useEffect(() => {
    if (!isHovered) {
      setOut(text);
      return;
    }
    let frame = 0;
    const id = window.setInterval(() => {
      const revealed = Math.floor(frame / 4);
      setOut(text.split("").map((c, i) => (c === " " ? " " : i < revealed ? c : rand())).join(""));
      frame++;
      if (revealed >= text.length) {
        window.clearInterval(id);
        setOut(text);
      }
    }, 25);
    return () => window.clearInterval(id);
  }, [isHovered, text]);

  return <span className={className}>{out}</span>;
}
