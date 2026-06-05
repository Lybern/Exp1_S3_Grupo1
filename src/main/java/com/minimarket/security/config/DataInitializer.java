package com.minimarket.security.config;

import java.util.Set;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.minimarket.entity.Rol;
import com.minimarket.entity.Usuario;
import com.minimarket.repository.RolRepository;
import com.minimarket.repository.UsuarioRepository;


@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner initData(
            RolRepository rolRepository,
            UsuarioRepository usuarioRepository,
            PasswordEncoder passwordEncoder
    ) {
        return args -> {

            usuarioRepository.deleteAll();
            rolRepository.deleteAll();

            Rol gerenteRole = new Rol();
            gerenteRole.setNombre("ROLE_GERENTE");

            Rol empleadoRole = new Rol();
            empleadoRole.setNombre("ROLE_EMPLEADO");

            Rol clienteRole = new Rol();
            clienteRole.setNombre("ROLE_CLIENTE");

            rolRepository.save(gerenteRole);
            rolRepository.save(empleadoRole);
            rolRepository.save(clienteRole);

            Usuario admin = new Usuario();
            admin.setUsername("admin");
            admin.setPassword(passwordEncoder.encode("1234"));
            admin.setRoles(Set.of(gerenteRole));

            Usuario empleado = new Usuario();
            empleado.setUsername("empleado");
            empleado.setPassword(passwordEncoder.encode("1234"));
            empleado.setRoles(Set.of(empleadoRole));

            Usuario cliente = new Usuario();
            cliente.setUsername("cliente");
            cliente.setPassword(passwordEncoder.encode("1234"));
            cliente.setRoles(Set.of(clienteRole));

            usuarioRepository.save(admin);
            usuarioRepository.save(empleado);
            usuarioRepository.save(cliente);
        };
    }
}