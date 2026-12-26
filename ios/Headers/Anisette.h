#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AnisetteServer AnisetteServer;

AnisetteServer * _Nullable anisette_start(const char * _Nonnull directory);
void anisette_stop(AnisetteServer * _Nullable server);

#ifdef __cplusplus
}
#endif
