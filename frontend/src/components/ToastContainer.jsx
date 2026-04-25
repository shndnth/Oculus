import { useCallback, useEffect, useRef, useState } from "react";

let toastId = 0;

const TONE_STYLES = {
  red: "border-red-500/50 bg-red-950/80",
  amber: "border-amber-500/50 bg-amber-950/80",
  emerald: "border-emerald-500/50 bg-emerald-950/80",
  cyan: "border-cyan-500/50 bg-cyan-950/80",
};

const TONE_ICONS = {
  red: (
    <svg className="h-4 w-4 flex-shrink-0 text-red-400" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.28 7.22a.75.75 0 00-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 101.06 1.06L10 11.06l1.72 1.72a.75.75 0 101.06-1.06L11.06 10l1.72-1.72a.75.75 0 00-1.06-1.06L10 8.94 8.28 7.22z" clipRule="evenodd" />
    </svg>
  ),
  amber: (
    <svg className="h-4 w-4 flex-shrink-0 text-amber-400" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 5a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 5zm0 9a1 1 0 100-2 1 1 0 000 2z" clipRule="evenodd" />
    </svg>
  ),
  emerald: (
    <svg className="h-4 w-4 flex-shrink-0 text-emerald-400" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.857-9.809a.75.75 0 00-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 10-1.06 1.061l2.5 2.5a.75.75 0 001.137-.089l4-5.5z" clipRule="evenodd" />
    </svg>
  ),
  cyan: (
    <svg className="h-4 w-4 flex-shrink-0 text-cyan-400" viewBox="0 0 20 20" fill="currentColor">
      <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a.75.75 0 000 1.5h.253a.25.25 0 01.244.304l-.459 2.066A1.75 1.75 0 0010.747 15H11a.75.75 0 000-1.5h-.253a.25.25 0 01-.244-.304l.459-2.066A1.75 1.75 0 009.253 9H9z" clipRule="evenodd" />
    </svg>
  ),
};

function Toast({ toast, onDismiss }) {
  const [exiting, setExiting] = useState(false);
  const timerRef = useRef(null);

  useEffect(() => {
    timerRef.current = setTimeout(() => {
      setExiting(true);
      setTimeout(() => onDismiss(toast.id), 300);
    }, toast.duration || 5000);


    return () => clearTimeout(timerRef.current);
  }, [toast.id, toast.duration, onDismiss]);

  const handleDismiss = useCallback(() => {
    clearTimeout(timerRef.current);
    setExiting(true);
    setTimeout(() => onDismiss(toast.id), 300);
  }, [toast.id, onDismiss]);

  const style = TONE_STYLES[toast.tone] || TONE_STYLES.emerald;
  const icon = TONE_ICONS[toast.tone] || TONE_ICONS.emerald;

  return (
    <div
      className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 shadow-xl backdrop-blur-sm ${style} ${exiting ? "toast-exit" : "toast-enter"}`}
    >
      {icon}
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-slate-100 leading-tight">{toast.message}</p>
        {toast.detail && (
          <p className="mt-0.5 text-xs text-slate-400">{toast.detail}</p>
        )}
      </div>
      <button
        onClick={handleDismiss}
        className="flex-shrink-0 rounded p-0.5 text-slate-500 transition hover:text-slate-300"
        aria-label="Dismiss"
      >
        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor">
          <path d="M6.28 5.22a.75.75 0 00-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 101.06 1.06L10 11.06l3.72 3.72a.75.75 0 101.06-1.06L11.06 10l3.72-3.72a.75.75 0 00-1.06-1.06L10 8.94 6.28 5.22z" />
        </svg>
      </button>
    </div>
  );
}

export function useToasts(maxToasts = 5) {
  const [toasts, setToasts] = useState([]);

  const addToast = useCallback(
    (message, { tone = "emerald", detail = "", duration = 5000 } = {}) => {
      const id = ++toastId;
      setToasts((prev) => [...prev.slice(-(maxToasts - 1)), { id, message, tone, detail, duration }]);
      return id;
    },
    [maxToasts]
  );

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  return { toasts, addToast, dismissToast };
}

export default function ToastContainer({ toasts, onDismiss }) {
  if (!toasts || toasts.length === 0) return null;

  return (
    <div className="fixed bottom-4 right-4 z-[9999] flex w-80 flex-col gap-2">
      {toasts.map((toast) => (
        <Toast key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
