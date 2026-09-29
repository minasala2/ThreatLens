// A tiny toast (pop-up message) store. It lives outside React so that non-component code,
// like the QueryClient's global error handler, can show a toast too.

export type ToastKind = "error" | "success" | "info";

export interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

let toasts: Toast[] = [];
let nextId = 1;
const listeners = new Set<() => void>();

function emit(): void {
  listeners.forEach((listener) => listener());
}

export function dismissToast(id: number): void {
  toasts = toasts.filter((t) => t.id !== id);
  emit();
}

function show(kind: ToastKind, message: string, durationMs = 6000): void {
  const id = nextId++;
  toasts = [...toasts.slice(-4), { id, kind, message }]; // keep at most 5 on screen
  emit();
  window.setTimeout(() => dismissToast(id), durationMs);
}

export const toast = {
  error: (message: string) => show("error", message, 8000),
  success: (message: string) => show("success", message),
  info: (message: string) => show("info", message),
};

// Used by useSyncExternalStore in <Toaster />.
export function subscribeToasts(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function getToasts(): Toast[] {
  return toasts;
}
