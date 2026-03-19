package com.idat.jwtdemo.model;

import java.io.Serializable;

public class JwtResponse implements Serializable {

    private static final long serialVersionUID = -8091879091924046844L;
    private final String jwttoken;

    // Constructor manual
    public JwtResponse(String jwttoken) {
        this.jwttoken = jwttoken;
    }

    // GETTER MANUAL (Fundamental para que Jackson genere el JSON)
    public String getJwttoken() {
        return this.jwttoken;
    }
}
