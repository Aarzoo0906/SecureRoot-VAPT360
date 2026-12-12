import type { ComponentPropsWithRef, ReactNode } from "react";

type Variant = "primary" | "secondary" | "ghost";

/** `ref` is an ordinary prop in React 19, so dialogs can focus a button. */
interface ButtonProps extends ComponentPropsWithRef<"button"> {
  variant?: Variant;
  size?: "sm" | "md";
  icon?: ReactNode;
}

const variantClasses: Record<Variant, string> = {
  primary:
    "bg-primary text-white hover:bg-primary-strong border border-transparent shadow-[0_1px_2px_rgb(3_10_53/0.18)]",
  secondary:
    "bg-surface-card text-text-main border border-border-strong hover:border-primary/60 hover:bg-primary/5 hover:text-primary-strong",
  ghost: "bg-transparent text-text-muted border border-transparent hover:bg-surface-raised hover:text-text-main",
};

export function Button({
  variant = "secondary",
  size = "md",
  icon,
  className = "",
  children,
  ...rest
}: ButtonProps) {
  const sizeClasses = size === "sm" ? "px-2.5 py-1.5 text-xs" : "px-3.5 py-2 text-sm";
  return (
    <button
      type="button"
      className={`inline-flex items-center gap-2 rounded-lg font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${sizeClasses} ${variantClasses[variant]} ${className}`}
      {...rest}
    >
      {icon}
      {children}
    </button>
  );
}
