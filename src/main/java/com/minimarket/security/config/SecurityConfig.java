package com.minimarket.security.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.minimarket.security.exception.CustomAccessDeniedHandler;
import com.minimarket.security.exception.JwtAuthenticationEntryPoint;
import com.minimarket.security.filter.JwtAuthenticationFilter;
import com.minimarket.security.service.CustomUserDetailsService;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private final CustomUserDetailsService customUserDetailsService;
    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;
    private final CustomAccessDeniedHandler customAccessDeniedHandler;

    public SecurityConfig(
            CustomUserDetailsService customUserDetailsService,
            JwtAuthenticationFilter jwtAuthenticationFilter,
            JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint,
            CustomAccessDeniedHandler customAccessDeniedHandler
    ) {
        this.customUserDetailsService = customUserDetailsService;
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.jwtAuthenticationEntryPoint = jwtAuthenticationEntryPoint;
        this.customAccessDeniedHandler = customAccessDeniedHandler;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http

                // CSRF
                //.csrf(csrf -> csrf
                  //      .ignoringRequestMatchers("/public/**", "/api/auth/**","/h2-console/**")
                //)

        .csrf(csrf -> csrf.disable())
        .headers(headers -> headers
                .frameOptions(frame -> frame.disable())
        )
        // Configurar el manejo de sesiones como STATELESS (Sin Estado)
        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .exceptionHandling(exc -> exc
                .authenticationEntryPoint(jwtAuthenticationEntryPoint)
                .accessDeniedHandler(customAccessDeniedHandler)
        )
              // Autorizaciones
                .authorizeHttpRequests(auth -> auth

                        // Autenticación JWT
                    .requestMatchers("/api/auth/register").permitAll()
                    .requestMatchers("/api/auth/registro-interno").hasRole("GERENTE")
                    .requestMatchers("/h2-console/**").permitAll()

                        // Públicos
                        .requestMatchers("/public/**").permitAll()
                        .requestMatchers("/api/auth/login", "/logout").permitAll()

                        // USUARIOS
                        .requestMatchers("/api/usuarios/**").hasRole("GERENTE")

                        // PRODUCTOS
                        .requestMatchers(HttpMethod.GET, "/api/productos/**").authenticated()
                        .requestMatchers(HttpMethod.POST, "/api/productos/**").hasRole("GERENTE")
                        .requestMatchers(HttpMethod.PUT, "/api/productos/**")
                        .hasAnyRole("GERENTE", "EMPLEADO")
                        .requestMatchers(HttpMethod.DELETE, "/api/productos/**")
                        .hasRole("GERENTE")

                        // CATEGORÍAS
                        .requestMatchers("/api/categorias/**")
                        .hasAnyRole("GERENTE", "EMPLEADO")

                        // INVENTARIO
                        .requestMatchers("/api/inventario/**")
                        .hasAnyRole("GERENTE", "EMPLEADO")

                        // VENTAS
                        .requestMatchers("/api/ventas/**")
                        .hasAnyRole("GERENTE", "EMPLEADO")

                        // DETALLE VENTAS
                        .requestMatchers("/api/detalle-ventas/**")
                        .hasAnyRole("GERENTE", "EMPLEADO")

                        // CARRITO
                        .requestMatchers("/api/carrito/**")
                        .hasAnyRole("CLIENTE", "GERENTE")

                        // Regla general
                        .anyRequest().authenticated()
                )

                // Login tradicional
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())

                // Logout
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/public/hola")
                        .permitAll()
                )

                // Añadir filtro JWT
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class
                );
                http.authenticationProvider(authenticationProvider());
                 return http.build();
         }

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration authConfig
    ) throws Exception {
        return authConfig.getAuthenticationManager();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();
        authProvider.setUserDetailsService(customUserDetailsService);
        authProvider.setPasswordEncoder(passwordEncoder());
        return authProvider;
    }
}