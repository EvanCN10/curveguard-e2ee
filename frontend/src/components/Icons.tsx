import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement>;

/** Custom geometric elliptic-curve emblem representing y^2 = x^3 + ax + b. */
export function CurveMarkIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.9}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M4 17C7 17 7.5 6 12 6C15.5 6 15.8 11.5 19.5 11.5" />
      <path d="M4 12H20" strokeOpacity={0.3} strokeDasharray="2 2" />
      <circle cx="8.8" cy="9.2" r="1.8" fill="currentColor" stroke="none" />
      <circle cx="15.2" cy="9.4" r="1.8" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function LockKeyIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
      {...props}
    >
      <rect x="4" y="9" width="12" height="8" rx="1.5" />
      <path d="M7 9V6.5C7 4.84 8.34 3.5 10 3.5C11.66 3.5 13 4.84 13 6.5V9" />
      <path d="M10 12.2V14.2" />
    </svg>
  );
}

export function ShieldAlertIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M10 2.5L16.5 5V9.5C16.5 13.5 13.7 16.6 10 17.7C6.3 16.6 3.5 13.5 3.5 9.5V5L10 2.5Z" />
      <path d="M10 7.2V10.6" />
      <circle cx="10" cy="13.3" r="0.8" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function ShieldCheckIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M10 2.5L16.5 5V9.5C16.5 13.5 13.7 16.6 10 17.7C6.3 16.6 3.5 13.5 3.5 9.5V5L10 2.5Z" />
      <path d="M7.2 10.2L9.2 12.2L13 8.2" />
    </svg>
  );
}

export function ReplayIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M4.5 8.5A6 6 0 1 1 6 14.2" />
      <path d="M4.5 4.5V8.5H8.5" />
    </svg>
  );
}

export function FileAttachIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M13.5 6.5L7.8 12.2C7 13 7 14.3 7.8 15.1C8.6 15.9 9.9 15.9 10.7 15.1L16.2 9.6C17.6 8.2 17.6 5.9 16.2 4.5C14.8 3.1 12.5 3.1 11.1 4.5L5.2 10.4C3.2 12.4 3.2 15.6 5.2 17.6" />
    </svg>
  );
}

export function DownloadFileIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M10 3.5V12.5" />
      <path d="M6.5 9.5L10 13L13.5 9.5" />
      <path d="M4 16H16" />
    </svg>
  );
}

export function SunIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      aria-hidden="true"
      {...props}
    >
      <circle cx="10" cy="10" r="3.5" />
      <path d="M10 2.5V4.2M10 15.8V17.5M2.5 10H4.2M15.8 10H17.5M4.7 4.7L5.9 5.9M14.1 14.1L15.3 15.3M15.3 4.7L14.1 5.9M5.9 14.1L4.7 15.3" />
    </svg>
  );
}

export function MoonIcon(props: IconProps) {
  return (
    <svg
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      <path d="M15.8 12.8A6.5 6.5 0 0 1 7.2 4.2A6.5 6.5 0 1 0 15.8 12.8Z" />
    </svg>
  );
}
