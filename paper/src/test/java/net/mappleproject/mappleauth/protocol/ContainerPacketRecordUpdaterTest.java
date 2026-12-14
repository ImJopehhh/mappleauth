package net.mappleproject.mappleauth.protocol;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ContainerPacketRecordUpdaterTest {

    public static final class DummyItemStack {
        public static final DummyItemStack EMPTY = new DummyItemStack("air");
        private final String name;

        public DummyItemStack(String name) {
            this.name = name;
        }

        public String name() {
            return name;
        }
    }

    public record SampleContainerSetContentPacket(
            int containerId,
            int stateId,
            List<DummyItemStack> items,
            DummyItemStack carriedItem
    ) {
    }

    @Test
    void clearsAllItemsAndCarriedItemInPlayerContainerRecord() throws Exception {
        DummyItemStack diamond = new DummyItemStack("diamond_block");
        SampleContainerSetContentPacket original = new SampleContainerSetContentPacket(
                0, 42, List.of(diamond, diamond, DummyItemStack.EMPTY, diamond), diamond
        );

        Object updatedObj = ContainerPacketRecordUpdater.clearPlayerContainerRecord(original);
        assertInstanceOf(SampleContainerSetContentPacket.class, updatedObj);
        SampleContainerSetContentPacket updated = (SampleContainerSetContentPacket) updatedObj;

        assertEquals(0, updated.containerId());
        assertEquals(42, updated.stateId());
        assertEquals(4, updated.items().size());
        assertTrue(updated.items().stream().allMatch(item -> item == DummyItemStack.EMPTY));
        assertSame(DummyItemStack.EMPTY, updated.carriedItem());
    }

    @Test
    void leavesNonPlayerContainersUntouched() throws Exception {
        DummyItemStack diamond = new DummyItemStack("diamond_block");
        SampleContainerSetContentPacket chestPacket = new SampleContainerSetContentPacket(
                5, 1, List.of(diamond), diamond
        );

        assertNull(ContainerPacketRecordUpdater.clearPlayerContainerRecord(chestPacket));
    }
}
