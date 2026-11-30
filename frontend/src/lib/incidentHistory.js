/** What an incident's history entries are called. The words are English here and translated when drawn. */
export const ACTION_LABELS = {
  created: "Opened", alert_added: "Alert added", alert_removed: "Alert removed", status_changed: "Status changed",
  note: "Note", merged: "Merged", title_changed: "Renamed",
};

export const actionLabel = (action) => ACTION_LABELS[action] || action.replace(/_/g, " ");
