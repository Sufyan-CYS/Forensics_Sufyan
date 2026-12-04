import { useEffect, useState } from "react";
import Lab from "./lab/Lab";
import Landing from "./sections/Landing";

function useHash() {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export default function App() {
  const hash = useHash();
  if (hash.startsWith("#/lab")) return <Lab onHome={() => (window.location.hash = "")} />;
  return (
    <Landing
      onLaunch={() => {
        window.location.hash = "#/lab";
        window.scrollTo(0, 0);
      }}
    />
  );
}
