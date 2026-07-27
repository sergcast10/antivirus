import './globals.css';

export const metadata = {
  title: 'AI Antivirus Dashboard',
  description: 'Next.js frontend for AI-based Antivirus Scanner',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body suppressHydrationWarning>
        {children}
      </body>
    </html>
  );
}
