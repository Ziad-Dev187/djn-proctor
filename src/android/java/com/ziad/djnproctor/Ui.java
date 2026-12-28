package com.ziad.djnproctor;

import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.text.InputFilter;
import android.text.Spanned;
import android.view.WindowManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Design system from the spec: deep navy, panel, gold seal accent.
 *  Programmatic views, full RTL when Arabic is chosen. */
final class Ui {
    static final int BG = Color.parseColor("#0E1626");
    static final int PANEL = Color.parseColor("#16213A");
    static final int PANEL2 = Color.parseColor("#1C2A47");
    static final int BORDER = Color.parseColor("#2A3A5C");
    static final int GOLD = Color.parseColor("#C9A227");
    static final int GOLD_DIM = Color.parseColor("#8A711C");
    static final int TEXT = Color.parseColor("#F2EDE3");
    static final int MUTED = Color.parseColor("#9AA7BD");
    static final int DANGER = Color.parseColor("#C0392B");
    static final int ON_GOLD = Color.parseColor("#141B2E");
    static final int OK = Color.parseColor("#7FB069");

    private Ui() {}
    private static final java.util.Map<Context,
            java.util.Set<android.app.Dialog>> DIALOGS =
            java.util.Collections.synchronizedMap(
                    new java.util.WeakHashMap<Context,
                            java.util.Set<android.app.Dialog>>());
    static void registerDialog(Context c, final android.app.Dialog d) {
        if (c == null || d == null) return;
        synchronized (DIALOGS) {
            java.util.Set<android.app.Dialog> set = DIALOGS.get(c);
            if (set == null) {
                set = java.util.Collections.newSetFromMap(
                        new java.util.WeakHashMap<android.app.Dialog,
                                Boolean>());
                DIALOGS.put(c, set);
            }
            set.add(d);
        }
        d.setOnDismissListener(new android.content.DialogInterface
                .OnDismissListener() {
            @Override public void onDismiss(
                    android.content.DialogInterface x) {
                synchronized (DIALOGS) {
                    for (java.util.Set<android.app.Dialog> set
                            : DIALOGS.values()) set.remove(d);
                }
            }
        });
    }
    /** Configuration change: every showing dialog refreshes
     *  direction and layout in place; typed forms stay. */
    static void refreshDialogsForConfig(Context c) {
        java.util.List<android.app.Dialog> copy;
        synchronized (DIALOGS) {
            java.util.Set<android.app.Dialog> set = DIALOGS.get(c);
            copy = set == null
                    ? new java.util.ArrayList<android.app.Dialog>()
                    : new java.util.ArrayList<android.app.Dialog>(set);
        }
        for (android.app.Dialog d : copy) {
            try {
                if (!d.isShowing() || d.getWindow() == null) continue;
                View decor = d.getWindow().getDecorView();
                if (decor != null) {
                    decor.setLayoutDirection(L.ar
                            ? View.LAYOUT_DIRECTION_RTL
                            : View.LAYOUT_DIRECTION_LTR);
                    decor.setTextDirection(L.ar
                            ? View.TEXT_DIRECTION_RTL
                            : View.TEXT_DIRECTION_LTR);
                    decor.requestLayout();
                }
                d.getWindow().setLayout(
                        WindowManager.LayoutParams.WRAP_CONTENT,
                        WindowManager.LayoutParams.WRAP_CONTENT);
            } catch (Throwable ignored) { }
        }
    }
    static void dismissDialogs(Context c) {
        java.util.List<android.app.Dialog> copy;
        synchronized (DIALOGS) {
            java.util.Set<android.app.Dialog> set = DIALOGS.remove(c);
            copy = set == null ? new java.util.ArrayList<android.app.Dialog>()
                    : new java.util.ArrayList<android.app.Dialog>(set);
        }
        for (android.app.Dialog d : copy) {
            try { if (d.isShowing()) d.dismiss(); }
            catch (Throwable ignored) { }
        }
    }

    static int dp(Context c, int v) {
        return (int) (v * c.getResources().getDisplayMetrics().density + 0.5f);
    }

    /** Strip bidi overrides and controls from untrusted display strings
     *  (app names, user text) so they cannot impersonate other text. */
    static String clean(String s) {
        return clean(s, 4000);
    }
    /** Full-length clean for license texts and long AI advice: bidi
     *  and controls stripped, nothing truncated. */
    static String cleanUnlimited(String s) {
        return clean(s, Integer.MAX_VALUE);
    }
    static String clean(String s, int maxChars) {
        if (s == null || maxChars <= 0) return "";
        StringBuilder out = new StringBuilder(Math.min(s.length(),
                maxChars));
        boolean truncated = false;
        for (int i = 0; i < s.length();) {
            if (s.charAt(i) == '\r') {
                if (i + 1 < s.length() && s.charAt(i + 1) == '\n') i++;
                i++;
                if (out.length() >= maxChars) {
                    truncated = true; break;
                }
                out.append('\n');
                continue;
            }
            int cp = s.codePointAt(i);
            int width = Character.charCount(cp);
            i += width;
            if (cp == '\n' || cp == '\t') {
                if (out.length() >= maxChars) { truncated = true; break; }
                out.append((char) cp);
                continue;
            }
            if (Logic.isFormatMark(cp)) continue;
            if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) cp = ' ';
            if (out.length() >= maxChars) { truncated = true; break; }
            // Never split a surrogate pair at the display cap.
            if (width == 2 && out.length() + 2 > maxChars) {
                truncated = true;
                break;
            }
            out.appendCodePoint(cp);
        }
        String value = out.toString();
        if (!truncated || maxChars == Integer.MAX_VALUE) return value;
        int keep = Logic.graphemeSafeEnd(value,
                Math.min(value.length(), maxChars - 1));
        return value.substring(0, keep) + "\u2026";
    }
    /** Every dialog is FLAG_SECURE from before it is shown, never
     *  flagged after the fact. */
    static AlertDialog showSecure(AlertDialog.Builder builder) {
        AlertDialog dialog = builder.create();
        registerDialog(dialog.getContext(), dialog);
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        dialog.show();
        if (dialog.getWindow() != null
                && dialog.getWindow().getDecorView() != null) {
            View decor = dialog.getWindow().getDecorView();
            decor.setLayoutDirection(L.ar
                    ? View.LAYOUT_DIRECTION_RTL
                    : View.LAYOUT_DIRECTION_LTR);
            decor.setTextDirection(L.ar
                    ? View.TEXT_DIRECTION_RTL
                    : View.TEXT_DIRECTION_LTR);
        }
        return dialog;
    }
    /** The one time picker, every call site alike: secure
     *  from before it shows, registered for dismissal, and
     *  RTL/LTR decor matching the chosen language. The
     *  caller's listener updates its button text. */
    static void showTimePicker(MainActivity a, int minuteOfDay,
            android.app.TimePickerDialog.OnTimeSetListener listener) {
        int minute = Math.max(0, Math.min(1439, minuteOfDay));
        android.app.TimePickerDialog picker =
                new android.app.TimePickerDialog(a, listener,
                        minute / 60, minute % 60, true);
        if (picker.getWindow() != null) {
            picker.getWindow().addFlags(
                    WindowManager.LayoutParams.FLAG_SECURE);
        }
        registerDialog(a, picker);
        picker.show();
        if (picker.getWindow() != null
                && picker.getWindow().getDecorView() != null) {
            View decor = picker.getWindow().getDecorView();
            decor.setLayoutDirection(L.ar
                    ? View.LAYOUT_DIRECTION_RTL
                    : View.LAYOUT_DIRECTION_LTR);
            decor.setTextDirection(L.ar
                    ? View.TEXT_DIRECTION_RTL
                    : View.TEXT_DIRECTION_LTR);
        }
    }
    /** A form dialog: the positive button runs the action and
     *  the dialog dismisses only when the action returns true.
     *  A validation error therefore keeps the dialog and every
     *  typed character exactly where they were. The builder's
     *  positive button must already be set (listener ignored). */
    interface FormAction {
        boolean onPositive(AlertDialog dialog);
        default void onCancel(AlertDialog dialog) { }
    }
    static AlertDialog showSecureForm(AlertDialog.Builder builder,
                                      final View draftForm,
                                      final FormAction action) {
        return showSecureForm(builder, new FormAction() {
            @Override public boolean onPositive(AlertDialog dialog) {
                return action.onPositive(dialog);
            }
            @Override public void onCancel(AlertDialog dialog) {
                Context ctx = dialog.getContext();
                if (ctx instanceof MainActivity && draftForm != null) {
                    MainActivity a = (MainActivity) ctx;
                    String prefix = a.draftPrefixOf(draftForm);
                    if (prefix != null) a.clearDraftPrefix(prefix);
                }
                action.onCancel(dialog);
            }
        });
    }
    static AlertDialog showSecureForm(AlertDialog.Builder builder,
                                      final FormAction action) {
        final AlertDialog dialog = showSecure(builder);
        Button positive = dialog.getButton(
                DialogInterface.BUTTON_POSITIVE);
        if (positive != null) {
            positive.setMinHeight(dp(dialog.getContext(), 48));
            positive.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (action.onPositive(dialog)) dialog.dismiss();
                }
            });
        }
        Button negative = dialog.getButton(
                DialogInterface.BUTTON_NEGATIVE);
        if (negative != null) {
            negative.setMinHeight(dp(dialog.getContext(), 48));
            negative.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    action.onCancel(dialog);
                    dialog.dismiss();
                }
            });
        }
        dialog.setOnCancelListener(
                new DialogInterface.OnCancelListener() {
            @Override public void onCancel(DialogInterface d) {
                action.onCancel(dialog);
            }
        });
        return dialog;
    }
    /** Polite live region: status/error text is announced by a
     *  screen reader when it appears or changes. */
    static <T extends View> T live(T view) {
        view.setAccessibilityLiveRegion(
                View.ACCESSIBILITY_LIVE_REGION_POLITE);
        return view;
    }
    /** Length cap that never splits a surrogate pair and cleans
     *  lone surrogates out of inserted/pasted text at input. */
    static void limit(final EditText input, final int maxChars) {
        input.setFilters(new InputFilter[]{new InputFilter() {
            @Override public CharSequence filter(CharSequence source,
                    int start, int end, Spanned dest, int dstart,
                    int dend) {
                // Multiline comes from the field itself, never
                // from the tag: draft tags overwrite the tag and
                // must not strip newlines from a note field.
                boolean multiline = (input.getInputType()
                        & android.text.InputType
                                .TYPE_TEXT_FLAG_MULTI_LINE) != 0
                        || Boolean.TRUE.equals(input.getTag());
                String cleaned = cleanControls(Logic.cleanLoneSurrogates(
                        source.subSequence(start, end).toString()),
                        multiline);
                int keep = maxChars - (dest.length() - (dend - dstart));
                if (keep < 0) keep = 0;
                if (cleaned.length() > keep) {
                    cleaned = cleaned.substring(0,
                            Logic.graphemeSafeEnd(cleaned, keep));
                }
                return cleaned;
            }
        }});
    }

    /** Control characters never enter a field: newline only in
     *  multiline note fields, every other control removed. */
    static String cleanControls(String text, boolean multiline) {
        if (text == null) return "";
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r') {
                if (i + 1 < text.length()
                        && text.charAt(i + 1) == '\n') i++;
                b.append(multiline ? '\n' : ' ');
            } else if (c == '\n') {
                b.append(multiline ? '\n' : ' ');
            } else if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) {
                continue;
            } else b.append(c);
        }
        return b.toString();
    }
    static GradientDrawable rounded(Context c, int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) d.setStroke(Math.max(1, dp(c, 1)), stroke);
        return d;
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setLayoutDirection(L.ar ? View.LAYOUT_DIRECTION_RTL
                : View.LAYOUT_DIRECTION_LTR);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setLayoutDirection(L.ar ? View.LAYOUT_DIRECTION_RTL
                : View.LAYOUT_DIRECTION_LTR);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout card(Context c, String title) {
        LinearLayout card = column(c);
        card.setBackground(rounded(c, PANEL, BORDER, 16));
        card.setPadding(dp(c, 16), dp(c, 14), dp(c, 16), dp(c, 14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 6), 0, dp(c, 6));
        card.setLayoutParams(lp);
        if (title != null) card.addView(title(c, title));
        return card;
    }

    static TextView title(Context c, String text) {
        TextView t = text(c, text, TEXT, 17);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, 0, 0, dp(c, 8));
        return t;
    }

    static TextView text(Context c, String s, int color, float size) {
        TextView t = new TextView(c);
        t.setText(clean(s));
        t.setTextColor(color);
        t.setTextSize(size);
        t.setLineSpacing(dp(c, 2), 1.15f);
        t.setTextDirection(L.ar ? View.TEXT_DIRECTION_RTL : View.TEXT_DIRECTION_LTR);
        return t;
    }

    static TextView body(Context c, String s) { return text(c, s, TEXT, 15); }
    /** Body text without the 4000-char display cap. */
    static TextView bodyLong(Context c, String s) {
        TextView t = text(c, "", TEXT, 13.5f);
        t.setText(cleanUnlimited(s));
        t.setTextIsSelectable(true);
        return t;
    }
    static TextView muted(Context c, String s) { return text(c, s, MUTED, 13.5f); }
    static TextView gold(Context c, String s) {
        TextView t = text(c, s, GOLD, 14);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    static Button button(Context c, String label, boolean primary) {
        Button b = new Button(c);
        b.setText(clean(label));
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setMinHeight(dp(c, 48));
        b.setTextColor(primary ? ON_GOLD : TEXT);
        b.setBackground(rounded(c, primary ? GOLD : PANEL2,
                primary ? GOLD : BORDER, 12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 5), 0, dp(c, 5));
        b.setLayoutParams(lp);
        b.setContentDescription(clean(label));
        return b;
    }

    static Button dangerButton(Context c, String label) {
        Button b = button(c, label, false);
        b.setTextColor(Color.parseColor("#F0B8B0"));
        b.setBackground(rounded(c, Color.parseColor("#3A1B18"), DANGER, 12));
        return b;
    }

    static Button smallButton(Context c, String label) {
        Button b = button(c, label, false);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(c, 3), dp(c, 4), dp(c, 3), dp(c, 4));
        b.setLayoutParams(lp);
        b.setPadding(dp(c, 14), dp(c, 6), dp(c, 14), dp(c, 6));
        b.setMinHeight(dp(c, 48));
        b.setMinWidth(dp(c, 48));
        return b;
    }

    static EditText input(Context c, String hint, String value, boolean multiline) {
        EditText e = new EditText(c);
        e.setTag(multiline);
        e.setHint(clean(hint));
        e.setText(value == null ? "" : cleanControls(value, multiline));
        e.setTextColor(TEXT);
        e.setHintTextColor(MUTED);
        e.setTextSize(15);
        e.setBackground(rounded(c, BG, BORDER, 12));
        e.setPadding(dp(c, 12), dp(c, 10), dp(c, 12), dp(c, 10));
        e.setMinHeight(dp(c, 48));
        if (multiline) {
            e.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                    | android.text.InputType
                            .TYPE_TEXT_FLAG_MULTI_LINE);
            e.setMinLines(3);
            e.setGravity(Gravity.TOP | Gravity.START);
        } else {
            e.setSingleLine(true);
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(c, 4), 0, dp(c, 4));
        e.setLayoutParams(lp);
        e.setContentDescription(clean(hint));
        return e;
    }

    static View divider(Context c) {
        View v = new View(c);
        v.setBackgroundColor(BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(c, 1)));
        lp.setMargins(0, dp(c, 8), 0, dp(c, 8));
        v.setLayoutParams(lp);
        return v;
    }

    static void addRow(LinearLayout parent, Context c, String label, String value) {
        LinearLayout r = row(c);
        TextView l = muted(c, label);
        l.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView v = body(c, value);
        v.setGravity(Gravity.END);
        r.addView(l);
        r.addView(v);
        r.setPadding(0, dp(c, 3), 0, dp(c, 3));
        parent.addView(r);
    }
}
