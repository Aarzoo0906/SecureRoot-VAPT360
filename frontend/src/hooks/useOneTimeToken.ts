import { useEffect, useRef, useState } from "react";

/**
 * Take the one-time `?token=` from the route into memory and immediately ask
 * the shell to replace the hash without it (`dropFromUrl`), so the token does
 * not stay in the address bar, the history or a screenshot. The token is
 * never logged. A reload after this point needs the original link again.
 */
export function useOneTimeToken(routeToken: string | undefined, dropFromUrl: () => void): string | null {
  const [token, setToken] = useState<string | null>(() => routeToken ?? null);
  // A second link opened while the page is mounted replaces the first.
  if (routeToken && routeToken !== token) setToken(routeToken);
  const drop = useRef(dropFromUrl);
  useEffect(() => {
    drop.current = dropFromUrl;
  });
  useEffect(() => {
    if (routeToken) drop.current();
  }, [routeToken]);
  return token;
}
