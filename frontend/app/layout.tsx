import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = { title: "Sentinel AI | Monitoring Console", description: "Independent monitoring for AI systems" };
export default function RootLayout({children}:{children:React.ReactNode}) { return <html lang="en"><body>{children}</body></html>; }
