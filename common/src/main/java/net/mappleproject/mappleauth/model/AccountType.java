package net.mappleproject.mappleauth.model;

public enum AccountType {
    OFFICIAL,
    CRACK,
    BEDROCK;

    public static AccountType fromString(String val) {
        if (val == null) return CRACK;
        String upper = val.trim().toUpperCase();
        if (upper.equals("PREMIUM")) return OFFICIAL;
        try {
            return AccountType.valueOf(upper);
        } catch (IllegalArgumentException e) {
            return CRACK;
        }
    }
}
