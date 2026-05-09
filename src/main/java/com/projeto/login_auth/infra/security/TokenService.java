package com.projeto.login_auth.infra.security;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTCreationException;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.projeto.login_auth.entity.Usuario;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

@Service
public class TokenService {

    @Value("${api.security.token.secret}")
    private String secret;

    public String geradorToken(Usuario usuario) {
        try{
            Algorithm algoritmo = Algorithm.HMAC256(secret);// Sempre passar chave secreta para criptografar

            // Geração do Token
            String token = JWT.create()
                    // Quem esta emitindo o token
                    .withIssuer("login-auth")
                    // Quem esta recebendo o token
                    .withSubject(usuario.getEmail())
                    // Tempo de expiração do token
                    .withExpiresAt(this.geradorDataExpiracao())
                    // Finaliza geração do token
                    .sign(algoritmo);
            return token;
        } catch (JWTCreationException exception){
            throw new RuntimeException("Erro na autenticação");
        }
    }

    public String validarToken(String token){
        try {
            Algorithm algoritmo = Algorithm.HMAC256(secret);// Sempre passar chave secreta para criptografar
            return JWT.require(algoritmo)
                    .withIssuer("login-auth")
                    .build()
                    .verify(token)
                    .getSubject();
        } catch (JWTVerificationException exception){
            return null;
        }
    }

    // Metodo para passar expiração do token
    private Instant geradorDataExpiracao(){
        // Token com 2 horas e expiração
        return LocalDateTime.now().plusHours(2).toInstant(ZoneOffset.of("-3"));// Fuzo horários
    }
}
