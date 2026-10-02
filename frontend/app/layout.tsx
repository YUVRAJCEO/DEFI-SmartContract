export const metadata = {
  title: "DeFiSentinel | Smart Contract Security",
  description: "AI-assisted continuous security assessment for DeFi protocols and smart contracts.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body style={{ margin: 0, background: "#050b12", color: "#edf6ff", fontFamily: "Inter, system-ui, sans-serif" }}>
        {children}
      </body>
    </html>
  );
}
