"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { GeneralSection } from "@/components/settings/general-section";
import { InvestigationSection } from "@/components/settings/investigation-section";
import { GraphSection } from "@/components/settings/graph-section";
import { ReportsSection } from "@/components/settings/reports-section";
import { AboutSection } from "@/components/settings/about-section";
import { SettingsNav, SettingsSection, isSettingsSection } from "@/components/settings/settings-nav";

const SECTION_CONTENT: Record<SettingsSection, React.ComponentType> = {
  general: GeneralSection,
  investigation: InvestigationSection,
  graph: GraphSection,
  reports: ReportsSection,
  about: AboutSection,
};

/**
 * Keeps the active section in `?section=` (same pattern the investigation
 * workspace uses for its `?tab=`) so a bookmarked/shared Settings link
 * lands on the same section, without ever refetching anything — this page
 * has no server data of its own.
 */
export function SettingsPageClient() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const sectionParam = searchParams.get("section");
  const active: SettingsSection = isSettingsSection(sectionParam) ? sectionParam : "general";

  function setActive(section: SettingsSection) {
    const params = new URLSearchParams(searchParams.toString());
    if (section === "general") params.delete("section");
    else params.set("section", section);
    const query = params.toString();
    router.replace(`/settings${query ? `?${query}` : ""}`, { scroll: false });
  }

  const ActiveSection = SECTION_CONTENT[active];

  return (
    <div className="flex flex-col gap-8 sm:flex-row sm:gap-10">
      <SettingsNav active={active} onChange={setActive} />
      <div className="min-w-0 flex-1">
        <ActiveSection />
      </div>
    </div>
  );
}
