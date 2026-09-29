import { Link } from "react-router-dom";

export function NotFoundPage() {
  return (
    <div className="card py-12 text-center">
      <h1 className="text-xl font-semibold">Page not found</h1>
      <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
        This address does not exist.{" "}
        <Link to="/dashboard" className="font-medium text-indigo-600 underline dark:text-indigo-400">
          Go to the Dashboard
        </Link>
      </p>
    </div>
  );
}
