// Guardian client context. Kept separate from index.ts so hooks can depend on
// it without a circular import.

import { createContext, createElement, useContext, type ReactNode } from "react";
import type { GuardianClient } from "./types";

const GuardianContext = createContext<GuardianClient | null>(null);

export function GuardianProvider({
  client,
  children,
}: {
  client: GuardianClient;
  children: ReactNode;
}) {
  return createElement(GuardianContext.Provider, { value: client }, children);
}

export function useGuardianClient(): GuardianClient {
  const client = useContext(GuardianContext);
  if (!client) throw new Error("useGuardianClient must be used inside a GuardianProvider.");
  return client;
}
