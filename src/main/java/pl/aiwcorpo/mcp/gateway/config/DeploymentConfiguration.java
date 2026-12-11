package pl.aiwcorpo.mcp.gateway.config;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;

import pl.aiwcorpo.mcp.gateway.confirm.AlwaysConfirmMarks;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationPolicy;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;

/**
 * The rule of the confirmation code of a call (mcp-contracts 9.0.0). The profile and the bounds of the installation are read once, by
 * {@code OperatorSettings}; the level itself comes from the stored security settings.
 */
@Configuration
public class DeploymentConfiguration {

    /**
     * The policy of every rule comes from the stored security settings in force, so a change is in force on the next request of every instance.
     * The settings, the store and the marks are asked for at the first call: they need the database, and the start-up checks come first.
     */
    @Bean
    ConfirmationLevels confirmationLevels(ObjectProvider<SecuritySettingsService> securitySettings, ObjectProvider<JdbcClient> jdbc,
                                          ObjectProvider<AlwaysConfirmMarks> marks) {
        return new ConfirmationLevels(() -> ConfirmationPolicy.of(securitySettings.getObject().effective().settings()), jdbc::getObject,
                (serverId, tool) -> marks.getObject().isMarked(serverId, tool));
    }
}
