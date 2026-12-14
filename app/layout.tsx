import "./globals.css";
export const metadata = { title: "CyberHuntLab OSI 1.0", description: "Análise defensiva open source com evidências verificáveis" };
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="pt-BR"><body>{children}</body></html>;
}
