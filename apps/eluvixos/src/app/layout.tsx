import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'EluvixOS Console',
  description: 'Modern Linux & nftables Next-Generation Firewall',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <script src="/theme-init.js" />
      </head>
      <body className="text-slate-100 antialiased selection:bg-emerald-500 selection:text-slate-950">
        {children}
      </body>
    </html>
  );
}
