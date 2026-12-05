// Every page in the app, in sidebar order (BUILD_PLAN Appendix F).
// `phase` says when a page gets built. Unfinished pages are kept in HIDDEN_NAV_ITEMS: they are not
// in the sidebar and have no route, so nobody lands on a placeholder during the demo (sat-polish).

import {
  AlertTriangle,
  Ban,
  BookOpen,
  Boxes,
  Brain,
  Database,
  FileText,
  Fish,
  LayoutDashboard,
  Network,
  Server,
  Search,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
  phase: number;
  description: string;
}

/** The phase that has been built so far. Pages with phase <= this are real pages. */
export const CURRENT_PHASE = 8;

export const NAV_ITEMS: NavItem[] = [
  { path: "/dashboard", label: "Dashboard", icon: LayoutDashboard, phase: 8, description: "Live overview of alerts, incidents and detections." },
  { path: "/check", label: "Check", icon: Search, phase: 6, description: "Check a web address or pasted text for phishing." },
  { path: "/datasets", label: "Datasets", icon: Database, phase: 1, description: "Upload or import datasets, preview rows and see class distribution." },
  { path: "/cleaning", label: "Cleaning", icon: Sparkles, phase: 2, description: "Build a cleaning recipe and produce a clean, split dataset version." },
  { path: "/features", label: "Features", icon: SlidersHorizontal, phase: 3, description: "Feature sets for network, URL and email tasks, with explorer charts." },
  { path: "/training", label: "Training", icon: Brain, phase: 4, description: "Train several algorithms, watch progress and compare results." },
  { path: "/models", label: "Models", icon: Boxes, phase: 5, description: "Register trained runs, activate one model per slot, tune the URL threshold." },
  { path: "/phishing", label: "Phishing Scanner", icon: Fish, phase: 6, description: "Scan a URL and see the verdict, the reasons and the OpenPhish result." },
  { path: "/network", label: "Network Analyzer", icon: Network, phase: 7, description: "Analyse flow files for DoS/DDoS, brute force and port scans (model + rules)." },
  { path: "/alerts", label: "Alerts", icon: AlertTriangle, phase: 8, description: "Triage alerts raised by the detectors." },
  { path: "/blocked", label: "Blocked", icon: Ban, phase: 14, description: "Blocked websites and email addresses, and attempts to reach them." },
  { path: "/incidents", label: "Incidents", icon: ShieldAlert, phase: 8, description: "Correlated groups of alerts about the same host." },
  { path: "/settings", label: "Settings", icon: Settings, phase: 9, description: "Users, API keys and application settings." },
  { path: "/system", label: "System", icon: Server, phase: 0, description: "Backend health and background jobs." },
];

/** Not built yet: hidden from the sidebar and the router until they exist. */
export const HIDDEN_NAV_ITEMS: NavItem[] = [
  { path: "/reports", label: "Reports", icon: FileText, phase: 10, description: "One-click experiment reports and benchmarks." },
  { path: "/help", label: "Help", icon: BookOpen, phase: 12, description: "How to use Threatifier, step by step." },
];

