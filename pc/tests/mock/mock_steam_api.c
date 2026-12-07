/* A minimal stand-in for steam_api64.dll's flat C API, for the CI only. It holds no Valve code: the same few exported names, the same shapes.
   LB_MOCK_STEAM=init_fail makes SteamAPI_Init fail; LB_MOCK_STEAM_OWNED="480,481" lists the app ids this "account" owns. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <stdlib.h>
static int inited = 0;
__declspec(dllexport) unsigned char SteamAPI_Init(void) {
  char b[32]; DWORD n = GetEnvironmentVariableA("LB_MOCK_STEAM", b, sizeof b);
  if (n > 0 && n < sizeof b && !strcmp(b, "init_fail")) return 0;
  inited = 1; return 1;
}
__declspec(dllexport) void *SteamAPI_SteamApps_v008(void) { return inited ? (void *)&inited : NULL; }
__declspec(dllexport) unsigned char SteamAPI_ISteamApps_BIsSubscribedApp(void *self, unsigned id) {
  char b[128]; DWORD n = GetEnvironmentVariableA("LB_MOCK_STEAM_OWNED", b, sizeof b);
  if (!self || n == 0 || n >= sizeof b) return 0;
  for (char *p = strtok(b, ","); p; p = strtok(NULL, ",")) if ((unsigned)strtoul(p, NULL, 10) == id) return 1;
  return 0;
}
