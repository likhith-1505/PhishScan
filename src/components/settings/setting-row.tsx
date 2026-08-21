interface SettingRowProps {
  label: string;
  description?: string;
  control: React.ReactNode;
}

/**
 * One preference row: label + optional description on the left, its
 * control on the right. The one layout primitive every Settings section
 * uses, wrapped in a `divide-y` container by the caller — so the whole
 * page reads as one consistent list of controls rather than a stack of
 * differently-shaped cards.
 */
export function SettingRow({ label, description, control }: SettingRowProps) {
  return (
    <div className="flex flex-col gap-2.5 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between sm:gap-6">
      <div className="max-w-sm">
        <p className="text-sm font-medium text-foreground">{label}</p>
        {description ? <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">{description}</p> : null}
      </div>
      <div className="shrink-0">{control}</div>
    </div>
  );
}
