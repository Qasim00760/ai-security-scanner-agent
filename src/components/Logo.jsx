export default function Logo({ className = 'size-8' }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="#0b1220" />
      <path d="M16 6.5 24 9.6v6.1c0 5-3.4 8.6-8 9.8-4.6-1.2-8-4.8-8-9.8V9.6z" fill="none" stroke="#5eead4" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="m12.4 16 2.6 2.6 4.8-5" fill="none" stroke="#f7f6f2" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
