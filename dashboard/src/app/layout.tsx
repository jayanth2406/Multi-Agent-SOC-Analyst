import type { Metadata } from "next";
import { Suspense } from "react";
import { IBM_Plex_Sans, IBM_Plex_Mono } from "next/font/google";
import "./globals.css";
import { AppDataProvider } from "@/components/soc/app-data";
import { AppSidebar } from "@/components/soc/app-sidebar";
import { AppHeader } from "@/components/soc/app-header";
import { CommandPalette } from "@/components/soc/command-palette";
import { NewInvestigation } from "@/components/soc/new-investigation";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";

// IBM Plex: designed for dense technical interfaces. Sans for reading, Mono for ids, addresses and code.
const sans = IBM_Plex_Sans({ variable: "--font-plex-sans", subsets: ["latin"], weight: ["400", "500", "600"] });
const mono = IBM_Plex_Mono({ variable: "--font-plex-mono", subsets: ["latin"], weight: ["400", "500"] });

export const metadata: Metadata = {
  title: "SOC Analyst — human review console",
  description: "Multi-agent SOC analyst: triage, investigation, reports and a human approval gate.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable} dark h-full antialiased`}>
      <body className="min-h-full bg-background font-sans text-foreground">
        <TooltipProvider>
          <AppDataProvider>
            <SidebarProvider>
              <Suspense fallback={null}>
                <AppSidebar />
                <SidebarInset>
                  <AppHeader />
                  <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 md:px-6">{children}</main>
                </SidebarInset>
              </Suspense>
              <CommandPalette />
              <NewInvestigation />
            </SidebarProvider>
          </AppDataProvider>
        </TooltipProvider>
        <Toaster richColors position="bottom-right" />
      </body>
    </html>
  );
}
