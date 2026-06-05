package com.minimarket.controller;

import java.util.Map;
import java.util.Set;

import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.minimarket.dto.JwtResponse;
import com.minimarket.dto.LoginRequest;
import com.minimarket.dto.PublicRegisterRequest;
import com.minimarket.dto.RegisterRequest;
import com.minimarket.entity.Rol;
import com.minimarket.entity.Usuario;
import com.minimarket.exception.AccountBlockedException;
import com.minimarket.exception.BadRequestException;
import com.minimarket.exception.NotFoundException;
import com.minimarket.repository.RolRepository;
import com.minimarket.repository.UsuarioRepository;
import com.minimarket.security.monitor.SuspiciousActivityService;
import com.minimarket.security.util.JwtUtil;
import com.minimarket.security.util.XssSanitizer;

import jakarta.servlet.http.HttpServletRequest;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UsuarioRepository usuarioRepository;
    private final RolRepository rolRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;
    private final SuspiciousActivityService suspiciousActivityService;

    public AuthController(
            UsuarioRepository usuarioRepository,
            RolRepository rolRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            JwtUtil jwtUtil,
            SuspiciousActivityService suspiciousActivityService
    ) {
        this.usuarioRepository = usuarioRepository;
        this.rolRepository = rolRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
        this.suspiciousActivityService = suspiciousActivityService;
    }

    @PostMapping("/registro-interno")
    public ResponseEntity<?> registroInterno(@RequestBody RegisterRequest request) {

        // Validación anti-NullPointer
        if (request.getUsername() == null || request.getRol() == null) {
            throw new BadRequestException("El nombre de usuario y el rol son obligatorios.");
        }

        String safeUsername = XssSanitizer.sanitize(request.getUsername());

        if (usuarioRepository.findByUsername(safeUsername).isPresent()) {
            throw new BadRequestException("El usuario ya existe");
        }
        
        if (request.getPassword() == null || !request.getPassword().matches("^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=!]).{8,}$")) {
            throw new BadRequestException("La contraseña debe tener mínimo 8 caracteres, al menos un número, una mayúscula, una minúscula y un carácter especial.");
        }

        Rol rol = rolRepository
                .findByNombre("ROLE_" + request.getRol().toUpperCase())
                .orElseThrow(() -> new NotFoundException("Rol no encontrado"));

        Usuario usuario = new Usuario();
        usuario.setUsername(safeUsername);
        usuario.setPassword(passwordEncoder.encode(request.getPassword()));
        usuario.setRoles(Set.of(rol));

        usuarioRepository.save(usuario);

        return ResponseEntity.ok(
                Map.of(
                        "mensaje", "Usuario registrado internamente con éxito",
                        "username", usuario.getUsername(),
                        "rol", request.getRol()
                )
        );
    }

    @PostMapping("/register")
    public ResponseEntity<?> publicRegister(@RequestBody PublicRegisterRequest request) {

        // Validación anti-NullPointer
        if (request.getUsername() == null) {
            throw new BadRequestException("El nombre de usuario es obligatorio.");
        }

        String safeUsername = XssSanitizer.sanitize(request.getUsername());

        if (usuarioRepository.findByUsername(safeUsername).isPresent()) {
            throw new BadRequestException("El usuario ya existe");
        }
        
        if (request.getPassword() == null || !request.getPassword().matches("^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=!]).{8,}$")) {
            throw new BadRequestException("La contraseña debe tener mínimo 8 caracteres, al menos un número, una mayúscula, una minúscula y un carácter especial.");
        }

        Rol rolCliente = rolRepository
                .findByNombre("ROLE_CLIENTE")
                .orElseThrow(() -> new NotFoundException("Rol CLIENTE no encontrado"));

        Usuario usuario = new Usuario();
        usuario.setUsername(safeUsername);
        usuario.setPassword(passwordEncoder.encode(request.getPassword()));
        usuario.setRoles(Set.of(rolCliente));

        usuarioRepository.save(usuario);

        return ResponseEntity.ok(
                Map.of(
                        "mensaje", "Cliente registrado correctamente",
                        "username", usuario.getUsername(),
                        "rol", "CLIENTE"
                )
        );
    }



    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest loginRequest, HttpServletRequest request) {

        // Validación anti-NullPointer
        if (loginRequest.getUsername() == null || loginRequest.getPassword() == null) {
            throw new BadRequestException("El usuario y la contraseña son obligatorios.");
        }

        if (suspiciousActivityService.isAccountBlocked(request, loginRequest.getUsername())) {
            throw new AccountBlockedException("Cuenta bloqueada temporalmente por demasiados intentos fallidos. Intente más tarde.");
        }

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()
                    )
            );
        } catch (AuthenticationException e) {
            suspiciousActivityService.recordFailedLogin(request, loginRequest.getUsername());
            throw new BadRequestException("Credenciales inválidas");
        }

        Usuario usuarioBD = usuarioRepository
                .findByUsername(loginRequest.getUsername())
                .orElseThrow(() -> new NotFoundException("Usuario no encontrado"));

        String token = jwtUtil.generateToken(usuarioBD);

        return ResponseEntity.ok(new JwtResponse(token));
    }
}