#pragma once
#include <ntifs.h>

namespace network
{
NTSTATUS initialize(PDRIVER_OBJECT driver);
void shutdown();
}
