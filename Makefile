# PS5 14.22 PUP decrypt + unpack (single payload)
#
#   export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
#   export PS5_HOST=<IP of your PS5>
#   export PS5_PORT=9021
#   make            # build pup1422_decrypt_unpack.elf
#   make test       # send to the ELF loader (elfldr/etaHEN)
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
CFLAGS  := -Wall -Werror -g \
  -DINPUT_PUP='"/data/pup/PS5UPDATE.PUP"' \
  -DDEC_DIR='"/data/pup"' \
  -DOUTPUT_ROOT='"/data/pup/extracted"' \
  -DLOG_PATH_USB='"/data/pup/pup.log"' \
  -DLOG_PATH_DATA='"/data/pup/pup.log"' \
  -DKEEP_DEC=0

all: $(ELF)

$(ELF): $(SRCS) inflate.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
