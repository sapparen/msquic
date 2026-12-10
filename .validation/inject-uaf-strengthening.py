#!/usr/bin/env python3
from pathlib import Path

path = Path("src/test/lib/ApiTest.cpp")
text = path.read_text(encoding="utf-8")
needle = '''    // The wrapper deletes AcceptedConnection after the shutdown callback but
    // leaves Listener.LastConnection pointing at the freed allocation.
    CxPlatSleep(50);
    if (getenv("MSQUIC_RESEARCH_CLEAR_LAST_CONNECTION") != nullptr) {
'''
insert = '''    // The wrapper deletes AcceptedConnection after the shutdown callback but
    // leaves Listener.LastConnection pointing at the freed allocation.
    CxPlatSleep(50);

    // Bounded strengthening experiment: determine whether the freed wrapper
    // allocation is immediately reused for a later legitimate connection. If
    // so, an application-cached copy of the stale pointer aliases the new
    // connection and can act on that connection. This branch is test-only and
    // is selected exclusively through an environment variable.
    if (getenv("MSQUIC_RESEARCH_HEAP_REUSE") != nullptr) {
        MsQuicConnection* StaleConnection = AcceptedConnection;
        auto* ReplacementClient = new(std::nothrow) MsQuicConnection(Registration);
        TEST_NOT_EQUAL(nullptr, ReplacementClient);
        if (ReplacementClient == nullptr) {
            return;
        }
        TEST_QUIC_SUCCEEDED(ReplacementClient->GetInitStatus());
        TEST_QUIC_SUCCEEDED(
            ReplacementClient->Start(
                ClientConfiguration,
                ServerLocalAddr.GetFamily(),
                QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()),
                ServerLocalAddr.GetPort()));
        TEST_TRUE(ReplacementClient->HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
        TEST_TRUE(Context.ServerConnected.WaitTimeout(TestWaitTimeout));

        MsQuicConnection* ReplacementServerConnection = Listener.LastConnection;
        printf(
            "[REUSE-CHECK] stale=%p replacement=%p\\n",
            (void*)StaleConnection,
            (void*)ReplacementServerConnection);
        fflush(stdout);

        if (StaleConnection != ReplacementServerConnection) {
            printf("[REUSE-NOT-OBSERVED] allocator did not reuse the freed wrapper allocation.\\n");
            fflush(stdout);
            ReplacementClient->Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE);
            TEST_TRUE(ReplacementClient->ShutdownCompleteEvent.WaitTimeout(TestWaitTimeout));
            TEST_TRUE(Context.ServerShutdownComplete.WaitTimeout(TestWaitTimeout));
            delete ReplacementClient;
            Client1.Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE);
            TEST_TRUE(Context.ServerShutdownComplete.WaitTimeout(TestWaitTimeout));
            return;
        }

        printf("[REUSE-OBSERVED] stale pointer aliases the new legitimate server connection.\\n");
        fflush(stdout);

        QUIC_STATISTICS_V2 ReplacementStatistics{};
        TEST_QUIC_SUCCEEDED(StaleConnection->GetStatistics(&ReplacementStatistics));
        printf("[REUSE-READ] stale pointer successfully accessed the replacement connection.\\n");
        fflush(stdout);

        if (getenv("MSQUIC_RESEARCH_HEAP_REUSE_SHUTDOWN") != nullptr) {
            StaleConnection->Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE);
            TEST_TRUE(ReplacementClient->ShutdownCompleteEvent.WaitTimeout(TestWaitTimeout));
            TEST_TRUE(Context.ServerShutdownComplete.WaitTimeout(TestWaitTimeout));
            printf("[REUSE-IMPACT] stale pointer shut down the replacement legitimate connection.\\n");
            fflush(stdout);
        } else {
            QUIC_STATISTICS_V2 ReplacementClientStatistics{};
            TEST_QUIC_SUCCEEDED(ReplacementClient->GetStatistics(&ReplacementClientStatistics));
            printf("[REUSE-CONTROL] replacement remained usable until explicit control shutdown.\\n");
            fflush(stdout);
            ReplacementClient->Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE);
            TEST_TRUE(ReplacementClient->ShutdownCompleteEvent.WaitTimeout(TestWaitTimeout));
            TEST_TRUE(Context.ServerShutdownComplete.WaitTimeout(TestWaitTimeout));
        }

        delete ReplacementClient;
        Client1.Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE);
        TEST_TRUE(Context.ServerShutdownComplete.WaitTimeout(TestWaitTimeout));
        return;
    }

    if (getenv("MSQUIC_RESEARCH_CLEAR_LAST_CONNECTION") != nullptr) {
'''

if needle not in text:
    raise SystemExit("expected baseline UAF test marker not found; refusing to modify source")
if text.count(needle) != 1:
    raise SystemExit(f"expected one baseline marker, found {text.count(needle)}")
path.write_text(text.replace(needle, insert, 1), encoding="utf-8")
print("Injected bounded LastConnection heap-reuse experiment")
