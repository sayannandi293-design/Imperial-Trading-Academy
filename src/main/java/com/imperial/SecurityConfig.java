package com.imperial;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class SecurityConfig {
 @Bean PasswordEncoder passwordEncoder(){return new BCryptPasswordEncoder();}
 @Bean UserDetailsService users(StudentAccountRepository accounts,@Value("${ADMIN_PASSWORD:}") String password,PasswordEncoder encoder){
  return username -> {
   if("admin".equals(username) && password!=null && password.length()>=12){
    return User.withUsername("admin").password(encoder.encode(password)).roles("ADMIN").build();
   }
   StudentAccount a=accounts.findByEmail(username.toLowerCase(java.util.Locale.ROOT))
     .orElseThrow(()->new UsernameNotFoundException("Account not found"));
   return User.withUsername(a.getEmail()).password(a.getPasswordHash()).roles("STUDENT").build();
  };
 }
 @Bean org.springframework.security.web.authentication.rememberme.PersistentTokenRepository persistentTokens(javax.sql.DataSource dataSource) {
  org.springframework.jdbc.core.JdbcTemplate jdbc=new org.springframework.jdbc.core.JdbcTemplate(dataSource);
  jdbc.execute("CREATE TABLE IF NOT EXISTS persistent_logins (username VARCHAR(254) NOT NULL, series VARCHAR(64) PRIMARY KEY, token VARCHAR(64) NOT NULL, last_used TIMESTAMP NOT NULL)");
  org.springframework.security.web.authentication.rememberme.JdbcTokenRepositoryImpl repo=new org.springframework.security.web.authentication.rememberme.JdbcTokenRepositoryImpl();
  repo.setDataSource(dataSource);
  return repo;
 }
 @Bean SecurityFilterChain security(HttpSecurity http,UserDetailsService users,
   org.springframework.security.web.authentication.rememberme.PersistentTokenRepository tokens,
   @Value("${REMEMBER_ME_KEY:${ADMIN_PASSWORD:}}") String rememberKey) throws Exception {
  return http.csrf(csrf->csrf
    .csrfTokenRepository(new org.springframework.security.web.csrf.CookieCsrfTokenRepository())
    .csrfTokenRequestHandler(new org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler()))
   .authorizeHttpRequests(a->a
    .requestMatchers("/","/index.html","/style.css","/app.js","/register.html","/register.js","/login","/login.html","/login.js","/actuator/health","/api/account/register","/api/account/csrf","/api/account/password/**","/api/account/verification/**","/verify-email.html","/verify-email.js","/forgot-password.html","/reset-password.html","/password.js","/policies.html","/faq.html","/api/session","/api/announcements","/api/offers","/api/visit").permitAll()
    .requestMatchers(org.springframework.http.HttpMethod.GET,"/api/courses","/api/courses/**").permitAll()
    .requestMatchers("/notifications.js").authenticated()
    .requestMatchers("/admin.html","/admin.js","/admin-extra.js","/admin-sections.js","/api/admin/**").hasRole("ADMIN")
    .requestMatchers("/api/payments/instructions").permitAll()
    .requestMatchers("/api/student/**","/checkout.html","/checkout.js").hasRole("STUDENT")
    .requestMatchers("/account.html","/account.js","/account-extra.js","/account-tabs.js","/api/account/me","/invoice.html","/invoice.js").hasRole("STUDENT")
    .anyRequest().denyAll())
    .formLogin(f->f.loginPage("/login.html").loginProcessingUrl("/login").failureUrl("/login.html?error").successHandler((request,response,authentication)->{
     boolean admin=authentication.getAuthorities().contains(new SimpleGrantedAuthority("ROLE_ADMIN"));
     response.sendRedirect(admin?"/admin.html":"/account.html");
    }).permitAll())
    .exceptionHandling(e->e
     .defaultAuthenticationEntryPointFor((request,response,exception)->response.sendError(401),
       new org.springframework.security.web.util.matcher.AntPathRequestMatcher("/api/admin/**"))
     .defaultAccessDeniedHandlerFor((request,response,exception)->response.sendError(403),
       new org.springframework.security.web.util.matcher.AntPathRequestMatcher("/api/admin/**")))
    .rememberMe(rm->rm
      .rememberMeParameter("remember-me")
      .rememberMeCookieName("ita-remember-me")
      .tokenRepository(tokens)
      .userDetailsService(users)
      .key(rememberKey)
      .tokenValiditySeconds(365*24*60*60)
      .useSecureCookie(true))
    .sessionManagement(sm->sm.sessionFixation(sf->sf.migrateSession())
      .maximumSessions(2).maxSessionsPreventsLogin(false))
    .logout(l->l.logoutSuccessUrl("/"))
    .build();
 }
}
