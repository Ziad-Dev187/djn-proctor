package com.ziad.djnproctor;

import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;

/** Minimal JSON reader/writer (no external dependency, runs on JVM tests
 *  and Android alike). Values: Map, List, String, Double, Boolean, null.
 *  Parser is depth- and size-capped: imported files are untrusted. */
final class Json {
    private Json() {}

    static final int MAX_DEPTH = 64;
    static final int MAX_CHARS = 80 * 1024 * 1024;
    // Array/total element caps applied while parsing, so a hostile file
    // cannot force unbounded allocation before schema checks run.
    static final int MAX_ARRAY_ELEMENTS = 250_000;
    // Lowered from 6M: 23 arrays x 250k one-digit numbers
    // (11.5 MB on the wire) OOMed a 128-192 MB heap as boxed
    // values. A legitimate document at every schema cap at
    // once (100k events, 30k sessions, 30k exits, areas,
    // templates, rules) is about 3.2M values, so 4.5M keeps
    // it parseable while the hostile shape is refused
    // cleanly during the parse, never by OOM. Number-only
    // arrays additionally parse into the compact NumList
    // below, so even the values under the cap stay cheap.
    static final int MAX_TOTAL_VALUES = 4_500_000;
    // Largest legitimate document is about 258k composite values
    // (100k events, 30k sessions+outcomes, 30k exits+answers+
    // reasons, areas/templates/rules and their lists). This cap
    // leaves headroom while stopping millions of tiny objects or
    // arrays before schema validation.
    static final int MAX_COMPOSITE_VALUES = 300_000;
    // No legitimate schema/AI object approaches this; the cap keeps
    // the array-backed object from turning hostile keys quadratic.
    static final int MAX_OBJECT_KEYS = 512;
    // Elements of arrays that mix value kinds materialise as
    // Object[] entries plus one object per distinct string or
    // number, unlike the compact homogeneous forms. No
    // legitimate schema or AI array mixes kinds at scale, so
    // mixed elements share one early budget: a hostile
    // alternating string/number shape is refused cleanly
    // during the parse instead of exhausting the heap.
    static final int MAX_MIXED_VALUES = 250_000;
    private static int mixedKind(Object v) {
        if (v instanceof String) return 1;
        if (v instanceof Number) return 2;
        if (v instanceof Map || v instanceof List) return 4;
        return 3;
    }
    private static final int MAX_CACHED_KEYS = 4096;

    /** A parsed JSON number that remembers whether its lexeme was an
     *  integer (no fraction, no exponent), so schema fields that must be
     *  integers can refuse 600000.0 or 6e5 instead of silently rounding. */
    static final class Num extends Number {
        final double v;
        final boolean integralLexeme;
        Num(double v, boolean integralLexeme) {
            this.v = v; this.integralLexeme = integralLexeme;
        }
        @Override public int intValue() { return (int) v; }
        @Override public long longValue() { return (long) v; }
        @Override public float floatValue() { return (float) v; }
        @Override public double doubleValue() { return v; }
    }

    // Small integral values repeat constantly in a legitimate
    // document (counters, minutes, scores); sharing one Num
    // per value keeps millions of them from each allocating.
    private static final Num[] SMALL_NUMS = new Num[1153];
    static {
        for (int i = 0; i < SMALL_NUMS.length; i++) {
            SMALL_NUMS[i] = new Num(i - 128, true);
        }
    }
    static Num num(double v, boolean integral) {
        if (integral && v >= -128 && v <= 1024
                && v == Math.floor(v)
                && Double.doubleToRawLongBits(v)
                        != Double.doubleToRawLongBits(-0.0)) {
            return SMALL_NUMS[(int) v + 128];
        }
        return new Num(v, integral);
    }

    /** Compact number-only array: values live in primitive
     *  arrays (9 bytes each) instead of a boxed Num plus a
     *  list reference per element. A non-number element or a
     *  mutation materialises the ordinary Object[] form, so
     *  every List operation keeps its usual meaning. */
    static final class NumList
            extends java.util.AbstractList<Object> {
        private double[] nums = new double[16];
        private boolean[] integral = new boolean[16];
        private Object[] objs;
        private int size;
        // Compact string-only form: chars in one array plus
        // offsets, so millions of small strings in a hostile
        // array cost a few bytes each instead of a String
        // object, its backing array and a list reference.
        // get() materialises one string at a time; any other
        // element type or mutation materialises the list.
        private char[] strChars;
        private byte[] strBytes;
        private int[] strOff;
        private int strLen;
        @Override public int size() { return size; }
        @Override public Object get(int i) {
            if (i < 0 || i >= size) {
                throw new IndexOutOfBoundsException(
                        String.valueOf(i));
            }
            if (objs != null) return objs[i];
            if (strOff != null) {
                return strBytes != null
                        ? new String(strBytes, strOff[i],
                                strOff[i + 1] - strOff[i],
                                java.nio.charset.StandardCharsets
                                        .ISO_8859_1)
                        : new String(strChars, strOff[i],
                                strOff[i + 1] - strOff[i]);
            }
            return num(nums[i], integral[i]);
        }
        private void materialise() {
            if (objs != null) return;
            objs = new Object[Math.max(16, size)];
            for (int i = 0; i < size; i++) {
                objs[i] = strOff != null
                        ? (strBytes != null
                                ? new String(strBytes, strOff[i],
                                        strOff[i + 1] - strOff[i],
                                        java.nio.charset
                                                .StandardCharsets
                                                .ISO_8859_1)
                                : new String(strChars, strOff[i],
                                        strOff[i + 1] - strOff[i]))
                        : num(nums[i], integral[i]);
            }
            nums = null; integral = null;
            strChars = null; strBytes = null;
            strOff = null; strLen = 0;
        }
        private void grow() {
            if (objs != null) {
                if (size == objs.length) {
                    Object[] next = new Object[objs.length + (objs.length >> 1) + 16];
                    System.arraycopy(objs, 0, next, 0, size);
                    objs = next;
                }
            } else if (size == nums.length) {
                double[] nn = new double[nums.length * 2];
                boolean[] ni = new boolean[integral.length * 2];
                System.arraycopy(nums, 0, nn, 0, size);
                System.arraycopy(integral, 0, ni, 0, size);
                nums = nn; integral = ni;
            }
        }
        @Override public boolean add(Object o) {
            add(size, o);
            return true;
        }
        @Override public void add(int i, Object o) {
            if (i < 0 || i > size) {
                throw new IndexOutOfBoundsException(
                        String.valueOf(i));
            }
            modCount++;
            if (objs == null && i == size && o instanceof String
                    && (strOff != null || size == 0)) {
                String text = (String) o;
                if (strOff == null) {
                    strOff = new int[17];
                    strBytes = new byte[64];
                    nums = null; integral = null;
                }
                if (size + 2 > strOff.length) {
                    int[] next = new int[strOff.length
                            + (strOff.length >> 1) + 16];
                    System.arraycopy(strOff, 0, next, 0, size + 1);
                    strOff = next;
                }
                int need = strLen + text.length();
                boolean latin = true;
                for (int j = 0; j < text.length(); j++) {
                    if (text.charAt(j) > 0xff) {
                        latin = false; break;
                    }
                }
                if (strBytes != null && !latin) {
                    strChars = new char[Math.max(need,
                            strBytes.length
                                    + (strBytes.length >> 1) + 64)];
                    for (int j = 0; j < strLen; j++) {
                        strChars[j] =
                                (char) (strBytes[j] & 0xff);
                    }
                    strBytes = null;
                }
                if (strBytes != null) {
                    if (need > strBytes.length) {
                        byte[] next = new byte[Math.max(need,
                                strBytes.length
                                        + (strBytes.length >> 1)
                                        + 64)];
                        System.arraycopy(strBytes, 0, next, 0,
                                strLen);
                        strBytes = next;
                    }
                    for (int j = 0; j < text.length(); j++) {
                        strBytes[strLen + j] =
                                (byte) text.charAt(j);
                    }
                } else {
                    if (need > strChars.length) {
                        char[] next = new char[Math.max(need,
                                strChars.length
                                        + (strChars.length >> 1)
                                        + 64)];
                        System.arraycopy(strChars, 0, next, 0,
                                strLen);
                        strChars = next;
                    }
                    text.getChars(0, text.length(), strChars,
                            strLen);
                }
                strLen = need;
                size++;
                strOff[size] = strLen;
                return;
            }
            if (objs == null && strOff == null
                    && o instanceof Num && i == size) {
                grow();
                nums[size] = ((Num) o).v;
                integral[size] = ((Num) o).integralLexeme;
                size++;
                return;
            }
            materialise();
            grow();
            System.arraycopy(objs, i, objs, i + 1, size - i);
            objs[i] = o;
            size++;
        }
        private static boolean latin1(String text) {
            for (int j = 0; j < text.length(); j++) {
                if (text.charAt(j) > 0xff) return false;
            }
            return true;
        }
        @Override public Object set(int i, Object o) {
            Object old = get(i);
            modCount++;
            if (objs == null && strOff != null
                    && o instanceof String
                    && ((String) o).length()
                            == strOff[i + 1] - strOff[i]
                    && (strBytes == null || latin1((String) o))) {
                if (strBytes != null) {
                    String text = (String) o;
                    for (int j = 0; j < text.length(); j++) {
                        strBytes[strOff[i] + j] =
                                (byte) text.charAt(j);
                    }
                } else {
                    ((String) o).getChars(0,
                            ((String) o).length(),
                            strChars, strOff[i]);
                }
            } else if (objs == null && strOff == null
                    && o instanceof Num) {
                nums[i] = ((Num) o).v;
                integral[i] = ((Num) o).integralLexeme;
            } else {
                materialise();
                objs[i] = o;
            }
            return old;
        }
        @Override public Object remove(int i) {
            Object old = get(i);
            modCount++;
            materialise();
            System.arraycopy(objs, i + 1, objs, i,
                    size - i - 1);
            objs[--size] = null;
            return old;
        }
        @Override public void clear() {
            modCount++;
            size = 0;
            strLen = 0;
            if (strOff != null) strOff[0] = 0;
            if (objs != null) {
                java.util.Arrays.fill(objs, null);
            }
        }
    }

    /** Array-backed JSON object: a 100k-event document parses into
     *  100k small objects, and a HashMap per event (table, nodes,
     *  repeated key strings) is what pushed a capped document past
     *  a mid-range phone heap. Insertion order is kept, lookup is
     *  linear over the handful of schema keys. */
    static final class Obj extends AbstractMap<String, Object> {
        // Keys and values interleaved in one array: one array
        // header per object instead of two, at 160k objects.
        private Object[] entries = new Object[16];
        private int size;
        // Lazy hash index for large objects: linear lookup is
        // right for the handful of schema keys, quadratic for
        // a hostile 512-key object parsed key by key.
        private int[] index;
        @Override public int size() { return size; }
        @Override public boolean containsKey(Object k) {
            return indexOf(k) >= 0;
        }
        @Override public Object get(Object k) {
            int i = indexOf(k);
            return i < 0 ? null : entries[i * 2 + 1];
        }
        private int indexOf(Object k) {
            if (!(k instanceof String)) return -1;
            if (index != null) {
                int mask = index.length - 1;
                int slot = spread((String) k) & mask;
                while (index[slot] != 0) {
                    int at = index[slot] - 1;
                    Object key = entries[at * 2];
                    if (key == k || key.equals(k)) return at;
                    slot = (slot + 1) & mask;
                }
                return -1;
            }
            for (int i = 0; i < size; i++) {
                Object key = entries[i * 2];
                if (key == k || key.equals(k)) return i;
            }
            return -1;
        }
        /** Secondary hash over the characters themselves, not
         *  String.hashCode alone: the Aa/BB family shares one
         *  hashCode for every combination, so a hashCode-only
         *  index clusters all 512 such keys into one probe
         *  chain. This FNV-style mix separates them. */
        static int spread(String k) {
            int h = 0x811c9dc5;
            for (int i = 0; i < k.length(); i++) {
                h ^= k.charAt(i);
                h *= 0x01000193;
                h ^= h >>> 13;
            }
            h ^= k.length() * 0x9e3779b9;
            h ^= h >>> 16;
            return h;
        }
        private void rebuildIndex() { rebuildIndex(size); }
        private void rebuildIndex(int minSize) {
            int cap = 64;
            while (cap < minSize * 2) cap <<= 1;
            index = new int[cap];
            for (int i = 0; i < size; i++) indexInsert(i);
        }
        private void indexInsert(int i) {
            int mask = index.length - 1;
            int slot = spread((String) entries[i * 2]) & mask;
            while (index[slot] != 0) slot = (slot + 1) & mask;
            index[slot] = i + 1;
        }
        @Override public Object put(String k, Object v) {
            int i = indexOf(k);
            if (i >= 0) {
                Object old = entries[i * 2 + 1];
                entries[i * 2 + 1] = v;
                return old;
            }
            if (size * 2 == entries.length) {
                Object[] ne = new Object[entries.length * 2];
                System.arraycopy(entries, 0, ne, 0, size * 2);
                entries = ne;
            }
            if (index != null
                    && (size + 1) * 2 > index.length) {
                rebuildIndex(size + 1);
            }
            entries[size * 2] = k;
            entries[size * 2 + 1] = v;
            size++;
            if (index != null) {
                indexInsert(size - 1);
            } else if (size >= 32) {
                rebuildIndex();
            }
            return null;
        }
        @Override public Object remove(Object k) {
            int i = indexOf(k);
            if (i < 0) return null;
            Object old = entries[i * 2 + 1];
            size--;
            System.arraycopy(entries, (i + 1) * 2, entries,
                    i * 2, (size - i) * 2);
            entries[size * 2] = null;
            entries[size * 2 + 1] = null;
            if (index != null) rebuildIndex();
            return old;
        }
        @Override public void clear() {
            for (int i = 0; i < size * 2; i++) entries[i] = null;
            size = 0;
            index = null;
        }
        @Override public java.util.Set<Map.Entry<String, Object>>
                entrySet() {
            return new AbstractSet<Map.Entry<String, Object>>() {
                @Override public int size() { return Obj.this.size; }
                @Override public Iterator<Map.Entry<String, Object>>
                        iterator() {
                    return new Iterator<Map.Entry<String, Object>>() {
                        private int i;
                        @Override public boolean hasNext() {
                            return i < Obj.this.size;
                        }
                        @Override public Map.Entry<String, Object> next() {
                            if (!hasNext()) {
                                throw new NoSuchElementException();
                            }
                            final int at = i++;
                            return new AbstractMap.SimpleEntry<String,
                                    Object>((String) entries[at * 2],
                                            entries[at * 2 + 1]) {
                                @Override public Object setValue(Object v) {
                                    Object old = entries[at * 2 + 1];
                                    entries[at * 2 + 1] = v;
                                    return old;
                                }
                            };
                        }
                    };
                }
            };
        }
    }

    static Object parse(String s) {
        if (s == null || s.length() > MAX_CHARS) throw new IllegalArgumentException("json size");
        Parser p = new Parser(s);
        Object v = p.value(0);
        p.ws();
        if (p.i != s.length()) throw new IllegalArgumentException("json trailing");
        return v;
    }

    /** Parse UTF-8 bytes directly: a near-cap Arabic document
     *  never materialises as one whole String beside its parse
     *  tree. Strict UTF-8 (overlong, encoded surrogates and
     *  out-of-range code points refuse), same caps and grammar
     *  as parse(String). */
    static Object parseUtf8(byte[] bytes) {
        return parseUtf8(bytes, 0, bytes == null ? 0 : bytes.length);
    }
    static Object parseUtf8(byte[] bytes, int off, int len) {
        if (bytes == null || off < 0 || len < 0
                || off + len > bytes.length || len > MAX_CHARS) {
            throw new IllegalArgumentException("json size");
        }
        ByteParser p = new ByteParser(bytes, off, off + len);
        Object v = p.value(0);
        p.ws();
        if (p.i != p.end) {
            throw new IllegalArgumentException("json trailing");
        }
        return v;
    }

    /** Bounded sharing for id/hash-shaped values (GUIDs and
     *  64-hex hashes repeat across sessions/events/exits): one
     *  copy per distinct value during this parse only, in a
     *  primitive-slot table. Distinct hostile values stop
     *  entering at the cap and are returned unshared. */
    private static final class IdIntern {
        private String[] table = new String[1024];
        private int used;
        private static boolean idShaped(String v) {
            int n = v.length();
            if (n == 64) {
                for (int i = 0; i < n; i++) {
                    char c = v.charAt(i);
                    if (!((c >= '0' && c <= '9')
                            || (c >= 'a' && c <= 'f')
                            || (c >= 'A' && c <= 'F'))) return false;
                }
                return true;
            }
            if (n != 36) return false;
            for (int i = 0; i < n; i++) {
                char c = v.charAt(i);
                if (i == 8 || i == 13 || i == 18 || i == 23) {
                    if (c != '-') return false;
                } else if (!((c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F'))) return false;
            }
            return true;
        }
        String intern(String v) {
            if (!idShaped(v)) return v;
            if (used >= 160_000) return v;
            if ((used + 1) * 2 > table.length) {
                String[] old = table;
                table = new String[old.length * 2];
                for (String x : old) {
                    if (x != null) insert(x);
                }
            }
            int mask = table.length - 1;
            int slot = Obj.spread(v) & mask;
            while (table[slot] != null) {
                if (table[slot].equals(v)) return table[slot];
                slot = (slot + 1) & mask;
            }
            table[slot] = v;
            used++;
            return v;
        }
        private void insert(String v) {
            int mask = table.length - 1;
            int slot = Obj.spread(v) & mask;
            while (table[slot] != null) slot = (slot + 1) & mask;
            table[slot] = v;
        }
    }

    private static final class ByteParser {
        final byte[] b; final int end; int i; int values;
        int composites; int mixedValues;
        final Map<String, String> keyCache =
                new LinkedHashMap<String, String>();
        final Map<String, String> smallValues =
                new LinkedHashMap<String, String>();
        int longKeys;
        final IdIntern idIntern = new IdIntern();
        String smallValue(String v) {
            if (v.length() > 16) return idIntern.intern(v);
            String hit = smallValues.get(v);
            if (hit != null) return hit;
            if (smallValues.size() < 8192) {
                smallValues.put(v, v);
            }
            return v;
        }
        ByteParser(byte[] b, int off, int end) {
            this.b = b; this.i = off; this.end = end;
        }
        String key(String parsed) {
            if (parsed.length() > 128) {
                if (++longKeys > 1024) {
                    throw new IllegalArgumentException(
                            "json too many distinct keys");
                }
                return parsed;
            }
            String hit = keyCache.get(parsed);
            if (hit != null) return hit;
            if (keyCache.size() >= MAX_CACHED_KEYS) {
                throw new IllegalArgumentException(
                        "json too many distinct keys");
            }
            keyCache.put(parsed, parsed);
            return parsed;
        }
        void ws() {
            while (i < end) {
                byte c = b[i];
                if (c == ' ' || c == '\t' || c == '\n'
                        || c == '\r') i++;
                else break;
            }
        }
        int peek() {
            ws();
            if (i >= end) {
                throw new IllegalArgumentException("json eof");
            }
            return b[i] & 0xff;
        }
        boolean word(String w) {
            if (i + w.length() > end) return false;
            for (int k = 0; k < w.length(); k++) {
                if (b[i + k] != (byte) w.charAt(k)) return false;
            }
            i += w.length();
            return true;
        }
        Object value(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("json depth");
            }
            if (++values > MAX_TOTAL_VALUES) {
                throw new IllegalArgumentException(
                        "json too many values");
            }
            int c = peek();
            if ((c == '{' || c == '[')
                    && ++composites > MAX_COMPOSITE_VALUES) {
                throw new IllegalArgumentException(
                        "json too many composite values");
            }
            if (c == '{') {
                i++;
                Map<String, Object> m = new Obj();
                if (peek() == '}') { i++; return m; }
                while (true) {
                    if (m.size() >= MAX_OBJECT_KEYS) {
                        throw new IllegalArgumentException(
                                "json object too large");
                    }
                    String k = key(string());
                    if (m.containsKey(k)) {
                        throw new IllegalArgumentException(
                                "json duplicate key");
                    }
                    if (peek() != ':') {
                        throw new IllegalArgumentException(
                                "json colon");
                    }
                    i++;
                    m.put(k, value(depth + 1));
                    int n = peek();
                    if (n == ',') { i++; continue; }
                    if (n == '}') { i++; return m; }
                    throw new IllegalArgumentException("json object");
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new NumList();
                if (peek() == ']') { i++; return l; }
                int firstKind = 0;
                boolean mixed = false;
                while (true) {
                    if (l.size() >= MAX_ARRAY_ELEMENTS) {
                        throw new IllegalArgumentException(
                                "json array too large");
                    }
                    Object element = value(depth + 1);
                    int kind = mixedKind(element);
                    if (firstKind == 0) {
                        firstKind = kind;
                    } else if (kind != firstKind && !mixed) {
                        mixed = true;
                        mixedValues += l.size();
                    }
                    if (mixed && ++mixedValues
                            > MAX_MIXED_VALUES) {
                        throw new IllegalArgumentException(
                                "json too many mixed values");
                    }
                    l.add(element);
                    int n = peek();
                    if (n == ',') { i++; continue; }
                    if (n == ']') { i++; return l; }
                    throw new IllegalArgumentException("json array");
                }
            }
            if (c == '"') return smallValue(string());
            if (word("true")) return Boolean.TRUE;
            if (word("false")) return Boolean.FALSE;
            if (word("null")) return null;
            int start = i;
            boolean integral = true;
            if (i < end && b[i] == '-') i++;
            if (i >= end) {
                throw new IllegalArgumentException("json number");
            }
            if (b[i] == '0') i++;
            else if (b[i] >= '1' && b[i] <= '9') {
                while (i < end && b[i] >= '0' && b[i] <= '9') i++;
            } else {
                throw new IllegalArgumentException("json number");
            }
            if (i < end && b[i] == '.') {
                integral = false;
                i++;
                if (i >= end || b[i] < '0' || b[i] > '9') {
                    throw new IllegalArgumentException(
                            "json number");
                }
                while (i < end && b[i] >= '0' && b[i] <= '9') i++;
            }
            if (i < end && (b[i] == 'e' || b[i] == 'E')) {
                integral = false;
                i++;
                if (i < end && (b[i] == '+' || b[i] == '-')) i++;
                if (i >= end || b[i] < '0' || b[i] > '9') {
                    throw new IllegalArgumentException(
                            "json number");
                }
                while (i < end && b[i] >= '0' && b[i] <= '9') i++;
            }
            try {
                Double v = Double.valueOf(new String(b, start,
                        i - start, java.nio.charset.StandardCharsets
                                .US_ASCII));
                if (v.isNaN() || v.isInfinite()) {
                    throw new IllegalArgumentException(
                            "json number");
                }
                return num(v.doubleValue(), integral);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("json number");
            }
        }
        /** One strict UTF-8 code point at i, advancing past it. */
        int codePoint() {
            int b0 = b[i] & 0xff;
            if (b0 < 0x80) { i++; return b0; }
            int cp, extra, min;
            if ((b0 & 0xe0) == 0xc0) {
                cp = b0 & 0x1f; extra = 1; min = 0x80;
            } else if ((b0 & 0xf0) == 0xe0) {
                cp = b0 & 0x0f; extra = 2; min = 0x800;
            } else if ((b0 & 0xf8) == 0xf0) {
                cp = b0 & 0x07; extra = 3; min = 0x10000;
            } else {
                throw new IllegalArgumentException("json utf-8");
            }
            if (i + extra >= end) {
                throw new IllegalArgumentException("json utf-8");
            }
            for (int k = 1; k <= extra; k++) {
                int bx = b[i + k] & 0xff;
                if ((bx & 0xc0) != 0x80) {
                    throw new IllegalArgumentException(
                            "json utf-8");
                }
                cp = (cp << 6) | (bx & 0x3f);
            }
            i += extra + 1;
            if (cp < min || cp > 0x10ffff
                    || (cp >= 0xd800 && cp <= 0xdfff)) {
                throw new IllegalArgumentException("json utf-8");
            }
            return cp;
        }
        String string() {
            if (peek() != '"') {
                throw new IllegalArgumentException("json string");
            }
            i++;
            StringBuilder out = null;
            int runStart = i;
            while (true) {
                if (i >= end) {
                    throw new IllegalArgumentException(
                            "json unterminated");
                }
                int c = b[i] & 0xff;
                if (c == '"') {
                    String tail = decodeRun(runStart, i);
                    i++;
                    return out == null ? tail
                            : out.append(tail).toString();
                }
                if (c == '\\' || c < 0x20) {
                    if (out == null) out = new StringBuilder();
                    out.append(decodeRun(runStart, i));
                    if (c < 0x20) {
                        throw new IllegalArgumentException(
                                "json control");
                    }
                    i++;
                    if (i >= end) break;
                    int e = b[i++] & 0xff;
                    switch (e) {
                        case '"': out.append('"'); break;
                        case '\\': out.append('\\'); break;
                        case '/': out.append('/'); break;
                        case 'b': out.append('\b'); break;
                        case 'f': out.append('\f'); break;
                        case 'n': out.append('\n'); break;
                        case 'r': out.append('\r'); break;
                        case 't': out.append('\t'); break;
                        case 'u': {
                            char u = unicodeEscape();
                            if (Character.isHighSurrogate(u)) {
                                if (i + 1 >= end || b[i] != '\\'
                                        || b[i + 1] != 'u') {
                                    throw new IllegalArgumentException(
                                            "json surrogate");
                                }
                                i += 2;
                                char low = unicodeEscape();
                                if (!Character.isLowSurrogate(low)) {
                                    throw new IllegalArgumentException(
                                            "json surrogate");
                                }
                                out.append(u).append(low);
                            } else if (Character.isLowSurrogate(u)) {
                                throw new IllegalArgumentException(
                                        "json surrogate");
                            } else {
                                out.append(u);
                            }
                            break;
                        }
                        default:
                            throw new IllegalArgumentException(
                                    "json escape");
                    }
                    runStart = i;
                    continue;
                }
                // Plain byte: part of the run; decodeRun validates
                // the whole run strictly when it closes.
                i++;
            }
            throw new IllegalArgumentException("json unterminated");
        }
        /** Strict-decodes one plain run (no escapes/controls). */
        String decodeRun(int from, int to) {
            int save = i;
            i = from;
            char[] chars = new char[Math.max(0, to - from)];
            int n = 0;
            while (i < to) {
                int cp = codePoint();
                if (cp < 0x20) {
                    throw new IllegalArgumentException(
                            "json control");
                }
                if (cp > 0xffff) {
                    chars[n++] = Character.highSurrogate(cp);
                    chars[n++] = Character.lowSurrogate(cp);
                } else {
                    chars[n++] = (char) cp;
                }
            }
            if (i != to) {
                throw new IllegalArgumentException("json utf-8");
            }
            i = save;
            return n == 0 ? "" : new String(chars, 0, n);
        }
        private char unicodeEscape() {
            if (i + 4 > end) {
                throw new IllegalArgumentException("json unicode");
            }
            int v = 0;
            for (int k = 0; k < 4; k++) {
                int h = b[i + k] & 0xff;
                int d;
                if (h >= '0' && h <= '9') d = h - '0';
                else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                else {
                    throw new IllegalArgumentException(
                            "json unicode");
                }
                v = v * 16 + d;
            }
            i += 4;
            return (char) v;
        }
    }

    private static final class Parser {
        final String s; int i; int values; int composites;
        int mixedValues;
        // Parse-local key sharing: repeated schema keys share one
        // copy during this parse only. Hostile unique keys never
        // enter the process-wide intern pool.
        final Map<String, String> keyCache =
                new LinkedHashMap<String, String>();
        final Map<String, String> smallValues =
                new LinkedHashMap<String, String>();
        int longKeys;
        final IdIntern idIntern = new IdIntern();
        String smallValue(String v) {
            if (v.length() > 16) return idIntern.intern(v);
            String hit = smallValues.get(v);
            if (hit != null) return hit;
            if (smallValues.size() < 8192) {
                smallValues.put(v, v);
            }
            return v;
        }
        Parser(String s) { this.s = s; }
        String key(String parsed) {
            if (parsed.length() > 128) {
                if (++longKeys > 1024) {
                    throw new IllegalArgumentException(
                            "json too many distinct keys");
                }
                return parsed;
            }
            String hit = keyCache.get(parsed);
            if (hit != null) return hit;
            if (keyCache.size() >= MAX_CACHED_KEYS) {
                throw new IllegalArgumentException(
                        "json too many distinct keys");
            }
            keyCache.put(parsed, parsed);
            return parsed;
        }
        // JSON whitespace is exactly space, tab, LF, CR. Any other
        // control character (VT, FF, NUL, BOM...) is rejected, not skipped.
        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
                else break;
            }
        }
        char peek() { ws(); if (i >= s.length()) throw new IllegalArgumentException("json eof"); return s.charAt(i); }
        Object value(int depth) {
            if (depth > MAX_DEPTH) throw new IllegalArgumentException("json depth");
            if (++values > MAX_TOTAL_VALUES) {
                throw new IllegalArgumentException("json too many values");
            }
            char c = peek();
            if ((c == '{' || c == '[')
                    && ++composites > MAX_COMPOSITE_VALUES) {
                throw new IllegalArgumentException(
                        "json too many composite values");
            }
            if (c == '{') {
                i++;
                Map<String, Object> m = new Obj();
                if (peek() == '}') { i++; return m; }
                while (true) {
                    if (m.size() >= MAX_OBJECT_KEYS) {
                        throw new IllegalArgumentException(
                                "json object too large");
                    }
                    String k = key(string());
                    if (m.containsKey(k)) throw new IllegalArgumentException("json duplicate key");
                    if (peek() != ':') throw new IllegalArgumentException("json colon");
                    i++;
                    m.put(k, value(depth + 1));
                    char n = peek();
                    if (n == ',') { i++; continue; }
                    if (n == '}') { i++; return m; }
                    throw new IllegalArgumentException("json object");
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new NumList();
                if (peek() == ']') { i++; return l; }
                int firstKind = 0;
                boolean mixed = false;
                while (true) {
                    if (l.size() >= MAX_ARRAY_ELEMENTS) {
                        throw new IllegalArgumentException("json array too large");
                    }
                    Object element = value(depth + 1);
                    int kind = mixedKind(element);
                    if (firstKind == 0) {
                        firstKind = kind;
                    } else if (kind != firstKind && !mixed) {
                        mixed = true;
                        mixedValues += l.size();
                    }
                    if (mixed && ++mixedValues
                            > MAX_MIXED_VALUES) {
                        throw new IllegalArgumentException(
                                "json too many mixed values");
                    }
                    l.add(element);
                    char n = peek();
                    if (n == ',') { i++; continue; }
                    if (n == ']') { i++; return l; }
                    throw new IllegalArgumentException("json array");
                }
            }
            if (c == '"') return smallValue(string());
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int start = i;
            boolean integral = true;
            if (i < s.length() && s.charAt(i) == '-') i++;
            if (i >= s.length()) throw new IllegalArgumentException("json number");
            if (s.charAt(i) == '0') i++;
            else if (s.charAt(i) >= '1' && s.charAt(i) <= '9') {
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            } else throw new IllegalArgumentException("json number");
            if (i < s.length() && s.charAt(i) == '.') {
                integral = false;
                i++;
                if (i >= s.length() || !Character.isDigit(s.charAt(i))) {
                    throw new IllegalArgumentException("json number");
                }
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                integral = false;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                if (i >= s.length() || !Character.isDigit(s.charAt(i))) {
                    throw new IllegalArgumentException("json number");
                }
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
            }
            try {
                Double v = Double.valueOf(s.substring(start, i));
                if (v.isNaN() || v.isInfinite()) throw new IllegalArgumentException("json number");
                return num(v.doubleValue(), integral);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("json number");
            }
        }
        String string() {
            if (peek() != '"') throw new IllegalArgumentException("json string");
            i++;
            // Fast path: a plain run with no escape, control or
            // surrogate is one substring, no builder churn.
            int start = i;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == '"') {
                    String out = start == i ? ""
                            : s.substring(start, i);
                    i++;
                    return out;
                }
                if (c == '\\' || c < 0x20
                        || Character.isSurrogate(c)) break;
                i++;
            }
            i = start;
            StringBuilder b = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c == '\\') {
                    if (i >= s.length()) break;
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': b.append('"'); break;
                        case '\\': b.append('\\'); break;
                        case '/': b.append('/'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'n': b.append('\n'); break;
                        case 'r': b.append('\r'); break;
                        case 't': b.append('\t'); break;
                        case 'u': {
                            char u = unicodeEscape();
                            if (Character.isHighSurrogate(u)) {
                                // Must be followed immediately by a low
                                // surrogate escape; a lone surrogate is
                                // refused, never stored.
                                if (i + 1 >= s.length() || s.charAt(i) != '\\'
                                        || s.charAt(i + 1) != 'u') {
                                    throw new IllegalArgumentException("json surrogate");
                                }
                                i += 2;
                                char low = unicodeEscape();
                                if (!Character.isLowSurrogate(low)) {
                                    throw new IllegalArgumentException("json surrogate");
                                }
                                b.append(u).append(low);
                            } else if (Character.isLowSurrogate(u)) {
                                throw new IllegalArgumentException("json surrogate");
                            } else {
                                b.append(u);
                            }
                            break;
                        }
                        default: throw new IllegalArgumentException("json escape");
                    }
                } else {
                    if (c < 0x20) throw new IllegalArgumentException("json control");
                    if (Character.isHighSurrogate(c)) {
                        if (i >= s.length()
                                || !Character.isLowSurrogate(s.charAt(i))) {
                            throw new IllegalArgumentException("json surrogate");
                        }
                        b.append(c).append(s.charAt(i++));
                    } else if (Character.isLowSurrogate(c)) {
                        throw new IllegalArgumentException("json surrogate");
                    } else {
                        b.append(c);
                    }
                }
            }
            throw new IllegalArgumentException("json unterminated");
        }
        private char unicodeEscape() {
            if (i + 4 > s.length()) throw new IllegalArgumentException("json unicode");
            int v = 0;
            for (int k = 0; k < 4; k++) {
                char h = s.charAt(i + k);
                int d;
                if (h >= '0' && h <= '9') d = h - '0';
                else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                else throw new IllegalArgumentException("json unicode");
                v = v * 16 + d;
            }
            i += 4;
            return (char) v;
        }
    }

    static String write(Object v) {
        return write(v, 256);
    }
    static String write(Object v, int capacityHint) {
        // Presizing avoids the doubling peak (old + new buffer)
        // when serialising a capped document.
        StringBuilder b = new StringBuilder(
                Math.max(16, Math.min(capacityHint, MAX_CHARS)));
        write(v, b, 0);
        return b.toString();
    }

    /** Streaming write into a caller-owned builder: no
     *  intermediate string copy for large documents. */
    static void writeTo(Object v, StringBuilder b) {
        write(v, b, 0);
    }
    private static void write(Object v, StringBuilder b, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("json depth");
        if (v == null) { b.append("null"); return; }
        if (v instanceof String) { writeStringTo((String) v, b); return; }
        if (v instanceof Boolean) { b.append(v); return; }
        if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (d == Math.floor(d) && !Double.isInfinite(d) && Math.abs(d) < 9.0e15) {
                b.append(Long.toString((long) d));
            } else b.append(Double.toString(d));
            return;
        }
        if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) b.append(',');
                first = false;
                writeStringTo(String.valueOf(e.getKey()), b);
                b.append(':');
                write(e.getValue(), b, depth + 1);
            }
            b.append('}');
            return;
        }
        if (v instanceof List) {
            b.append('[');
            boolean first = true;
            for (Object o : (List<?>) v) {
                if (!first) b.append(',');
                first = false;
                write(o, b, depth + 1);
            }
            b.append(']');
            return;
        }
        throw new IllegalArgumentException("json type " + v.getClass());
    }

    static void writeStringTo(String s, StringBuilder b) {
        if (s == null) { b.append("null"); return; }
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    /** One serialisation sink for the String and byte forms of
     *  a document, so both writers emit identical JSON. */
    interface Sink {
        Sink append(String ascii);
        Sink append(char c);
        Sink append(long v);
        Sink append(boolean v);
        void jsonString(String s);
    }
    static final class StringSink implements Sink {
        final StringBuilder b;
        StringSink(int capacity) {
            b = new StringBuilder(Math.max(16, capacity));
        }
        public Sink append(String ascii) {
            b.append(ascii); return this;
        }
        public Sink append(char c) { b.append(c); return this; }
        public Sink append(long v) { b.append(v); return this; }
        public Sink append(boolean v) {
            b.append(v); return this;
        }
        public void jsonString(String s) { writeStringTo(s, b); }
    }
    /** Presized UTF-8 byte sink: serialising a near-cap Arabic
     *  document holds the bytes once, never a UTF-16 String and
     *  its encoded copy beside the document. Lone surrogates
     *  encode as U+FFFD, exactly as String.getBytes(UTF_8). */
    static final class Utf8Sink implements Sink {
        byte[] buf; int n;
        Utf8Sink(long capacityHint) {
            long cap = Math.max(1024L,
                    Math.min(capacityHint, 80L * 1024 * 1024));
            buf = new byte[(int) cap];
        }
        /** Exact presize: the buffer is the final array, so
         *  toBytes returns it without a copy. */
        Utf8Sink(long exactSize, boolean exact) {
            if (!exact) throw new IllegalArgumentException("exact");
            buf = new byte[(int) Math.max(1L, exactSize)];
        }
        void appendRawByte(int byteValue) { put(byteValue); }
        /** Arbitrary text as UTF-8, code point by code point
         *  (lone surrogates as U+FFFD). */
        void appendText(String text) {
            for (int i = 0; i < text.length();) {
                int cp = text.codePointAt(i);
                i += Character.charCount(cp);
                if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
                appendCodePoint(cp);
            }
        }
        void appendCodePointRaw(int cp) {
            if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
            appendCodePoint(cp);
        }
        private void ensure(int extra) {
            if (extra < 0) {
                throw new IllegalArgumentException("json size");
            }
            if ((long) n + extra <= buf.length) return;
            long want = Math.max((long) buf.length * 2,
                    (long) n + extra);
            if (want > 96L * 1024 * 1024) {
                throw new IllegalArgumentException("json size");
            }
            byte[] next = new byte[(int) want];
            System.arraycopy(buf, 0, next, 0, n);
            buf = next;
        }
        private void put(int byteValue) {
            ensure(1);
            buf[n++] = (byte) byteValue;
        }
        public Sink append(String ascii) {
            // Reserve the exact UTF-8 length: reserving only
            // length() overflowed on non-ASCII, and reserving
            // the 3x worst case breaks exact presizing into a
            // doubling copy beside a near-cap document.
            long exact = 0;
            for (int i = 0; i < ascii.length();) {
                int cp = ascii.codePointAt(i);
                i += Character.charCount(cp);
                if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
                exact += cp < 0x80 ? 1 : cp < 0x800 ? 2
                        : cp > 0xffff ? 4 : 3;
                if (exact > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("json size");
                }
            }
            ensure((int) exact);
            for (int i = 0; i < ascii.length();) {
                int cp = ascii.codePointAt(i);
                i += Character.charCount(cp);
                if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
                appendCodePoint(cp);
            }
            return this;
        }
        public Sink append(char c) {
            if (c < 0x80) put(c);
            else appendCodePoint(c);
            return this;
        }
        public Sink append(long v) {
            return append(Long.toString(v));
        }
        public Sink append(boolean v) {
            return append(v ? "true" : "false");
        }
        private void appendCodePoint(int cp) {
            if (cp < 0x80) {
                put(cp);
            } else if (cp < 0x800) {
                ensure(2);
                buf[n++] = (byte) (0xc0 | (cp >>> 6));
                buf[n++] = (byte) (0x80 | (cp & 0x3f));
            } else if (cp > 0xffff) {
                ensure(4);
                buf[n++] = (byte) (0xf0 | (cp >>> 18));
                buf[n++] = (byte) (0x80 | ((cp >>> 12) & 0x3f));
                buf[n++] = (byte) (0x80 | ((cp >>> 6) & 0x3f));
                buf[n++] = (byte) (0x80 | (cp & 0x3f));
            } else {
                ensure(3);
                buf[n++] = (byte) (0xe0 | (cp >>> 12));
                buf[n++] = (byte) (0x80 | ((cp >>> 6) & 0x3f));
                buf[n++] = (byte) (0x80 | (cp & 0x3f));
            }
        }
        public void jsonString(String s) {
            if (s == null) { append("null"); return; }
            put('"');
            for (int i = 0; i < s.length();) {
                int cp = s.codePointAt(i);
                i += Character.charCount(cp);
                switch (cp) {
                    case '"': append("\\\""); break;
                    case '\\': append("\\\\"); break;
                    case '\b': append("\\b"); break;
                    case '\f': append("\\f"); break;
                    case '\n': append("\\n"); break;
                    case '\r': append("\\r"); break;
                    case '\t': append("\\t"); break;
                    default:
                        if (cp < 0x20) {
                            append(String.format("\\u%04x", cp));
                        } else if (cp >= 0xd800 && cp <= 0xdfff) {
                            appendCodePoint(0xfffd);
                        } else {
                            appendCodePoint(cp);
                        }
                }
            }
            put('"');
        }
        byte[] toBytes() {
            if (n == buf.length) return buf;
            byte[] out = new byte[n];
            System.arraycopy(buf, 0, out, 0, n);
            return out;
        }
        int size() { return n; }
    }

    // --- typed accessors, tolerant of missing/wrong-typed fields ---------
    @SuppressWarnings("unchecked")
    static Map<String, Object> obj(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : new LinkedHashMap<String, Object>();
    }
    @SuppressWarnings("unchecked")
    static List<Object> arr(Object v) {
        return v instanceof List ? (List<Object>) v : new ArrayList<Object>();
    }
    static String str(Map<String, Object> m, String k, String def) {
        Object v = m.get(k);
        return v instanceof String ? (String) v : def;
    }
    static long lng(Map<String, Object> m, String k, long def) {
        Object v = m.get(k);
        if (v instanceof Num && !((Num) v).integralLexeme) {
            throw new IllegalArgumentException("json integer field: " + k);
        }
        return v instanceof Number ? ((Number) v).longValue() : def;
    }
    static int integer(Map<String, Object> m, String k, int def) {
        Object v = m.get(k);
        if (v instanceof Num && !((Num) v).integralLexeme) {
            throw new IllegalArgumentException("json integer field: " + k);
        }
        return v instanceof Number ? ((Number) v).intValue() : def;
    }
    static boolean bool(Map<String, Object> m, String k, boolean def) {
        Object v = m.get(k);
        return v instanceof Boolean ? (Boolean) v : def;
    }
    static List<String> strList(Map<String, Object> m, String k) {
        List<String> out = new ArrayList<String>();
        for (Object o : arr(m.get(k))) if (o instanceof String) out.add((String) o);
        return out;
    }
    static Map<String, Object> map() { return new Obj(); }
    static List<Object> listOfStrings(List<String> in) {
        List<Object> out = new ArrayList<Object>();
        if (in != null) out.addAll(in);
        return out;
    }
}
