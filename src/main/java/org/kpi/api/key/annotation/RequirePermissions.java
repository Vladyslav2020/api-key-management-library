package org.kpi.api.key.annotation;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface RequirePermissions {
    String[] value();
    PermissionMode mode() default PermissionMode.ALL;
    String description() default "";
    boolean requireDpop() default false; // New DPoP requirement flag

    enum PermissionMode {
        ALL, ANY
    }
}

