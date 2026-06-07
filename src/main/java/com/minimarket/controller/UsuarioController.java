package com.minimarket.controller;

import com.minimarket.dto.UsuarioUpdateDTO; // Ajustado a tu nomenclatura
import com.minimarket.entity.Rol;
import com.minimarket.entity.Usuario;
import com.minimarket.service.RolService;
import com.minimarket.service.UsuarioService;
import com.minimarket.exception.NotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/usuarios")
@PreAuthorize("hasRole('GERENTE')")
public class UsuarioController {

    @Autowired
    private UsuarioService usuarioService;

    @Autowired
    private RolService rolService;

    @GetMapping
    public List<Usuario> listarUsuarios() {
        return usuarioService.findAll();
    }

    @GetMapping("/{id}")
    public ResponseEntity<Usuario> obtenerUsuarioPorId(@PathVariable Long id) {
        Optional<Usuario> usuario = usuarioService.findById(id);
        return usuario.map(ResponseEntity::ok) 
                .orElseGet(() -> ResponseEntity.notFound().build()); 
    }

    @PutMapping("/{id}")
    public ResponseEntity<Usuario> actualizarUsuario(@PathVariable Long id, @RequestBody UsuarioUpdateDTO updateDTO) {
        Usuario usuarioExistente = usuarioService.findById(id)
                .orElseThrow(() -> new NotFoundException("Usuario no encontrado"));

        if (updateDTO.getUsername() != null) {
            usuarioExistente.setUsername(updateDTO.getUsername());
        }

        if (updateDTO.getRoles() != null) {
            Set<Rol> nuevosRoles = updateDTO.getRoles().stream()
                    .map(nombreRol -> rolService.findByNombre("ROLE_" + nombreRol.toUpperCase())
                            .orElseThrow(() -> new NotFoundException("Rol " + nombreRol + " no encontrado")))
                    .collect(Collectors.toSet());
            usuarioExistente.setRoles(nuevosRoles);
        }

        return ResponseEntity.ok(usuarioService.save(usuarioExistente));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> eliminarUsuario(@PathVariable Long id) {
        Optional<Usuario> usuario = usuarioService.findById(id);
        if (usuario.isPresent()) { 
            usuarioService.deleteById(id); 
            return ResponseEntity.noContent().build(); 
        }
        return ResponseEntity.notFound().build(); 
    }
}