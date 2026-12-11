package pl.aiwcorpo.mcp.gateway.support;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationService;

/** A confirmation service the test does not use, which still answers which calls need a code: every write, as in 8.x. */
public final class ConfirmationMocks {

    private ConfirmationMocks() {
    }

    public static ConfirmationService unused() {
        ConfirmationService confirmations = mock(ConfirmationService.class);
        when(confirmations.levels()).thenReturn(ConfirmationLevels.writesOnly());
        return confirmations;
    }
}
