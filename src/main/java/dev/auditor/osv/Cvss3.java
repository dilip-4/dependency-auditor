package dev.auditor.osv;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalDouble;

/** CVSS v3.0/v3.1 base score from a vector string, per the FIRST specification. */
public final class Cvss3 {

    private Cvss3() {
    }

    public static OptionalDouble baseScore(String vector) {
        if (vector == null || !vector.startsWith("CVSS:3")) {
            return OptionalDouble.empty();
        }
        Map<String, String> m = new HashMap<>();
        for (String part : vector.split("/")) {
            String[] kv = part.split(":", 2);
            if (kv.length == 2) {
                m.put(kv[0], kv[1]);
            }
        }
        try {
            boolean changed = "C".equals(require(m, "S"));
            double av = switch (require(m, "AV")) {
                case "N" -> 0.85; case "A" -> 0.62; case "L" -> 0.55; case "P" -> 0.2;
                default -> throw new IllegalArgumentException("AV");
            };
            double ac = switch (require(m, "AC")) {
                case "L" -> 0.77; case "H" -> 0.44;
                default -> throw new IllegalArgumentException("AC");
            };
            double pr = switch (require(m, "PR")) {
                case "N" -> 0.85;
                case "L" -> changed ? 0.68 : 0.62;
                case "H" -> changed ? 0.5 : 0.27;
                default -> throw new IllegalArgumentException("PR");
            };
            double ui = switch (require(m, "UI")) {
                case "N" -> 0.85; case "R" -> 0.62;
                default -> throw new IllegalArgumentException("UI");
            };
            double c = cia(require(m, "C"));
            double i = cia(require(m, "I"));
            double a = cia(require(m, "A"));

            double iss = 1 - (1 - c) * (1 - i) * (1 - a);
            double impact = changed
                    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
                    : 6.42 * iss;
            double exploitability = 8.22 * av * ac * pr * ui;
            if (impact <= 0) {
                return OptionalDouble.of(0.0);
            }
            double raw = changed ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
            return OptionalDouble.of(roundUp(raw));
        } catch (IllegalArgumentException e) {
            return OptionalDouble.empty();
        }
    }

    private static String require(Map<String, String> m, String key) {
        String v = m.get(key);
        if (v == null) {
            throw new IllegalArgumentException(key);
        }
        return v;
    }

    private static double cia(String v) {
        return switch (v) {
            case "H" -> 0.56; case "L" -> 0.22; case "N" -> 0.0;
            default -> throw new IllegalArgumentException("CIA");
        };
    }

    /** CVSS 3.1 "Roundup": smallest number with one decimal that is >= input, avoiding float noise. */
    static double roundUp(double value) {
        long intInput = Math.round(value * 100000);
        if (intInput % 10000 == 0) {
            return intInput / 100000.0;
        }
        return (Math.floor(intInput / 10000.0) + 1) / 10.0;
    }
}
