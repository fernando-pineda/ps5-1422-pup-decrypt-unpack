# PS5 14.22 PUP decrypt + unpack (single payload)
#
#   export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
#   export PS5_HOST=<ip deiner PS5>
#   export PS5_PORT=9021
#   make            # pup1422_decrypt_unpack.elf bauen
#   make test       # an den ELF-Loader (elfldr/etaHEN) senden
#
# SDK: https://github.com/ps5-payload-dev/sdk

PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := pup1422_decrypt_unpack.elf
SRCS    := pup_tool.c
CFLAGS  := -Wall -Werror -g

all: $(ELF)

$(ELF): $(SRCS) inflate.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
