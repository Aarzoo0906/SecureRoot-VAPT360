/**
 * Form primitives: FormField (label + hint + error wiring), Input, Select,
 * Textarea. Every control is labelled, error text is linked through
 * `aria-describedby`, and `aria-invalid` is set when an error is shown.
 *
 *   <FormField label="Name" required error={errors.name} hint="As on the contract">
 *     {(field) => <Input {...field} value={name} onChange={(e) => setName(e.target.value)} />}
 *   </FormField>
 *
 * The render-prop hands the control its `id`, `aria-*` attributes and the
 * `required` flag so the three stay in step. Styling follows the controls
 * that already exist on the Findings page.
 */
import { forwardRef, useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";

export interface FieldControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  required?: boolean;
}

interface FormFieldProps {
  label: string;
  children: (control: FieldControlProps) => ReactNode;
  hint?: string;
  error?: string | null;
  required?: boolean;
  /** Visually hide the label (it stays available to screen readers). */
  hideLabel?: boolean;
  className?: string;
}

export function FormField({ label, children, hint, error, required = false, hideLabel = false, className = "" }: FormFieldProps) {
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={`flex flex-col gap-1 ${className}`}>
      <label htmlFor={id} className={`text-[11px] font-medium text-text-muted ${hideLabel ? "sr-only" : ""}`}>
        {label}
        {required && <span aria-hidden="true" className="ml-0.5 text-critical">*</span>}
      </label>
      {children({ id, "aria-describedby": describedBy, "aria-invalid": error ? true : undefined, required })}
      {hint && !error && <p id={hintId} className="text-[11px] text-text-dim">{hint}</p>}
      {error && <p id={errorId} role="alert" className="text-[11px] text-critical-fg">{error}</p>}
    </div>
  );
}

export const controlClass =
  "w-full rounded-lg border border-border-strong bg-surface-card px-2.5 py-1.5 text-xs text-text-main placeholder:text-text-dim " +
  "focus:border-primary focus:outline-none focus:ring-2 focus:ring-primary/20 disabled:cursor-not-allowed disabled:opacity-60 aria-[invalid=true]:border-critical";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className = "", ...rest },
  ref,
) {
  return <input ref={ref} className={`${controlClass} ${className}`} {...rest} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea(
  { className = "", rows = 3, ...rest },
  ref,
) {
  return <textarea ref={ref} rows={rows} className={`${controlClass} ${className}`} {...rest} />;
});

export interface SelectOption<V extends string = string> {
  value: V;
  label: string;
  disabled?: boolean;
}

interface SelectProps<V extends string> extends Omit<SelectHTMLAttributes<HTMLSelectElement>, "onChange" | "value"> {
  value: V | "";
  options: ReadonlyArray<SelectOption<V>>;
  onChange: (value: V | "") => void;
  /** Text of an empty first option ("All", "Select…"). Omit for none. */
  placeholder?: string;
}

export function Select<V extends string = string>({ value, options, onChange, placeholder, className = "", ...rest }: SelectProps<V>) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value as V | "")} className={`${controlClass} ${className}`} {...rest}>
      {placeholder !== undefined && <option value="">{placeholder}</option>}
      {options.map((option) => (
        <option key={option.value} value={option.value} disabled={option.disabled}>{option.label}</option>
      ))}
    </select>
  );
}

/** Compact labelled select for filter toolbars (the Findings page pattern). */
export function FilterSelect<V extends string = string>({ label, ...props }: SelectProps<V> & { label: string }) {
  return (
    <FormField label={label}>
      {(field) => <Select {...field} {...props} className={`w-auto min-w-[8rem] ${props.className ?? ""}`} />}
    </FormField>
  );
}
