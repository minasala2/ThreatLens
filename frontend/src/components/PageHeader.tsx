import { HelpCircle } from "lucide-react";

interface Props {
  title: string;
  description: string;
  help?: string;
}

/** Page title, one-line description and a "?" with a longer explanation on hover/focus. */
export function PageHeader({ title, description, help }: Props) {
  return (
    <div className="mb-6">
      <div className="flex items-center gap-2">
        <h1 className="text-2xl font-bold">{title}</h1>
        {help && (
          <span className="group relative">
            <button type="button" aria-label={`Help: ${title}`} className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
              <HelpCircle className="h-5 w-5" />
            </button>
            <span
              role="tooltip"
              className="invisible absolute left-0 top-7 z-10 w-72 rounded-lg bg-slate-800 p-3 text-xs font-normal text-white shadow-lg group-focus-within:visible group-hover:visible"
            >
              {help}
            </span>
          </span>
        )}
      </div>
      <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{description}</p>
    </div>
  );
}
