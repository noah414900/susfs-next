KPM_NAME ?= susfs
TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= $(HOME)/KernelPatch

CC = $(TARGET_COMPILE)gcc
CFLAGS += -nostdinc
CFLAGS += -fno-pic -fno-PIC -fno-pie -fno-stack-protector
CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions
INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

objs := $(KPM_NAME).o

all: $(KPM_NAME).kpm

$(KPM_NAME).kpm: ${objs}
	${CC} -r -o $@ $^

%.o: %.c
	${CC} $(CFLAGS) $(INCLUDE_FLAGS) -T$(KPM_NAME).lds -c -O2 -o $@ $<

.PHONY: clean
clean:
	rm -rf *.kpm *.o
