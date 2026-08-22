/**
 * The one supplementary list of keyboard interactions that are genuinely
 * NOT discrete, one-shot actions — continuous list/graph cursor movement
 * (J/K, Home/End, arrow-key graph adjacency) and the chord mechanism
 * itself. Everything that IS a discrete action (navigate somewhere,
 * generate a report, fit the graph, open a node) is a real command in
 * `useCommandRegistry` instead, with its own `shortcut` field — this file
 * is never a second copy of those. Both the `?` shortcuts overlay and
 * Settings → General's "Keyboard shortcuts" disclosure render commands +
 * this list together, so there is exactly one place each kind of shortcut
 * is described.
 */
export interface NavigationShortcut {
  context: string;
  keys: string;
  description: string;
}

export const NAVIGATION_SHORTCUTS: NavigationShortcut[] = [
  { context: "Global", keys: "/", description: "Focus the nearest search or URL field on the current page" },
  { context: "Global", keys: "Esc", description: "Close the active dialog, popover, or palette" },
  {
    context: "Global",
    keys: "Cmd/Ctrl+Shift+C",
    description: "Copy the current investigation's ID (while one is open)",
  },
  { context: "Findings", keys: "J K", description: "Next / previous finding" },
  { context: "Findings", keys: "Enter O", description: "Expand or collapse the selected finding" },
  { context: "Findings", keys: "Home End", description: "First / last finding" },
  { context: "Infrastructure", keys: "J K", description: "Next / previous node" },
  { context: "Infrastructure", keys: "Enter", description: "Inspect the selected node" },
  { context: "Infrastructure", keys: "E", description: "Inspect the selected node's first relationship" },
  { context: "Infrastructure", keys: "← →", description: "Move to a connected incoming / outgoing node" },
  { context: "Infrastructure", keys: "↑ ↓", description: "Cycle among the current node's other neighbours" },
  { context: "Evidence", keys: "J K", description: "Next / previous evidence item" },
  { context: "Evidence", keys: "C", description: "Copy the selected evidence value" },
  { context: "Evidence", keys: "Esc", description: "Return focus to the evidence list" },
  { context: "History & Reports", keys: "J K", description: "Move through the list" },
  { context: "History & Reports", keys: "Enter", description: "Open the selected row" },
];
