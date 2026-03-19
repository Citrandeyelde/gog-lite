package com.idat.jwtdemo.model;


import java.io.Serializable;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;


import java.io.Serializable;

public class JwtRequest implements Serializable {

    private static final long serialVersionUID = 5926468583005150707L;

    @JsonProperty("username")
    private String username;
    @JsonProperty("password")
    private String password;

    // Constructor vacío (necesario para JSON)
    public JwtRequest() {
    }

    public JwtRequest(String username, String password) {
        this.username = username;
        this.password = password;
    }

    // ESTE ES EL MÉTODO QUE EL CONTROLADOR NO ENCUENTRA
    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    // TAMBIÉN NECESITARÁS EL GET DEL PASSWORD
    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }
}

