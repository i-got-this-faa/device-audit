"use client";

import { createContext, type ReactNode } from "react";
import { setNonce } from "get-nonce";

export const ContentNonce = createContext<string | undefined>(undefined);

// Radix scroll locking injects a <style> through react-style-singleton, which reads the nonce from get-nonce.
export function ContentNonceProvider({ nonce, children }: { nonce?: string; children: ReactNode }) {
  if (nonce && typeof document !== "undefined") setNonce(nonce);
  return <ContentNonce.Provider value={nonce}>{children}</ContentNonce.Provider>;
}
